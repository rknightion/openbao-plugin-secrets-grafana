package grafanasecrets

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	rotationCleanupDelay = 10 * time.Minute
	parentNameRole       = "parent"

	// rotationGrace is longer than any request can go on using the old token:
	// issueTimeout, then undoTimeout for the lease and again for a helper.
	rotationGrace = 2 * time.Minute
	// rotationRetry spares the Cloud API's limit on writes.
	rotationRetry = 10 * time.Minute
)

func (b *backend) pathRotateRoot() *framework.Path {
	return &framework.Path{
		Pattern: "config/rotate-root",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: knownFieldsOnly(b.rotateRoot), ForwardPerformanceStandby: true},
		},
		HelpSynopsis: "Replace the parent token.",
		HelpDescription: "Creates a new token for the same service account or access policy, stores it, and deletes the old one. " +
			"Needs parent_identity and parent_token_name in config. The new token expires after parent_ttl, if that is set. " +
			"With rotation_period in config, the engine does this by itself.",
	}
}

func (b *backend) rotateRoot(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	b.configMu.Lock()
	defer b.configMu.Unlock()

	resp, err := b.rotate(ctx, req.Storage, false)

	return resp, codedError(err)
}

// rotate runs with configMu held. A scheduled rotation leaves the old token to
// the periodic task, so that no request loses it half way.
func (b *backend) rotate(ctx context.Context, s logical.Storage, scheduled bool) (*logical.Response, error) {
	resp, err := b.replaceParent(ctx, s, scheduled)
	b.metrics.rotate.WithLabelValues(outcome(err)).Inc()

	return resp, err
}

func (b *backend) replaceParent(ctx context.Context, s logical.Storage, scheduled bool) (*logical.Response, error) {
	cfg, err := getConfig(ctx, s)
	if err != nil {
		return nil, err
	}

	if err := readyToRotate(cfg); err != nil {
		return nil, err
	}

	if cfg.Retiring != nil {
		old := cfg.Retiring.TokenName
		if err := b.retire(ctx, s, cfg); errors.Is(err, logical.ErrReadOnly) {
			return nil, err
		} else if err != nil {
			return nil, fmt.Errorf("the last rotation left %s, which could not be deleted: %w", old, err)
		}
	}

	t := cfg.parentTarget()

	c, err := b.newClient(cfg)
	if err != nil {
		return nil, err
	}

	identityID, _, err := c.findParent(ctx, cfg)
	if err != nil {
		return nil, err
	}

	now := b.now()
	rec := &cleanupRecord{
		Name:       newName(parentNameRole),
		Due:        now.Add(rotationCleanupDelay).Unix(),
		URL:        cfg.URL,
		IdentityID: identityID,
		target:     t,
	}
	if cfg.ParentTTL != 0 {
		rec.TokenExpiresAt = now.Unix() + cfg.ParentTTL
	}

	key := rec.key()

	if err := putJSON(ctx, s, key, rec); err != nil {
		return nil, err
	}

	_, value, err := c.createToken(ctx, t, identityID, rec.Name, time.Duration(cfg.ParentTTL)*time.Second, now)
	if err != nil {
		rec.nothing = refused(err)
		b.undo(ctx, s, cfg, key, rec, refused(err))

		if statusOf(err) == http.StatusBadRequest {
			return nil, fmt.Errorf("%w; if Grafana limits token lifetimes, set or lower parent_ttl", err)
		}

		return nil, err
	}

	next := *cfg
	next.Token = value
	next.ParentTokenName = rec.Name
	next.Retiring = &retiring{TokenName: cfg.ParentTokenName, IdentityID: identityID, Region: t.Region}
	next.ExpiryChecked = true
	next.ParentExpiresAt = 0

	if cfg.ParentTTL != 0 {
		next.ParentExpiresAt = now.Unix() + cfg.ParentTTL
	}

	if err := b.tryParent(ctx, &next, t, identityID); err != nil {
		b.undo(ctx, s, cfg, key, rec, refused(err))

		return nil, fmt.Errorf("the new token does not work, so the old one stays: %w", err)
	}

	next.RotationClockStart = b.now().Unix()
	if scheduled {
		next.Retiring.DeleteAfter = b.now().Add(rotationGrace).Unix()
	}

	// The moment of change. If this fails, the record decides later which of
	// the two tokens to delete, by looking at the config.
	if err := putJSON(ctx, s, configKey, &next); err != nil {
		return nil, err
	}

	if err := forget(ctx, s, key, rec); err != nil {
		b.Logger().Warn("could not delete a cleanup record; it does no harm", "name", rec.Name, "error", err)
	}

	resp := &logical.Response{Data: map[string]any{"parent_token_name": rec.Name}}

	if scheduled {
		return resp, nil
	}

	if err := b.retire(ctx, s, &next); err != nil {
		resp.AddWarning(fmt.Sprintf("the new token is in use, but the old one (%s) is not deleted yet and will be tried again every minute: %s", cfg.ParentTokenName, err))
	}

	return resp, nil
}

func readyToRotate(cfg *config) error {
	switch {
	case cfg == nil:
		return errNoConfig()
	case !cfg.namesParent():
		return badRequest("rotation needs parent_identity and parent_token_name in config")
	case cfg.Mode == modeCloud && cfg.Region == "":
		return badRequest("rotation needs region in config")
	}

	return nil
}

// findParent looks the parent token up by the names in the config. A 400 means
// that the names are wrong.
func (c *client) findParent(ctx context.Context, cfg *config) (string, *object, error) {
	t := cfg.parentTarget()

	identity, err := c.findIdentity(ctx, t, cfg.ParentIdentity)
	if err != nil {
		return "", nil, err
	}

	if identity == nil {
		return "", nil, badRequest("parent_identity: Grafana has nothing named %q", cfg.ParentIdentity)
	}

	token, err := c.findToken(ctx, t, identity.ID, cfg.ParentTokenName)
	if err != nil {
		return "", nil, err
	}

	if token == nil {
		return "", nil, badRequest("parent_token_name: %q has no token named %q; if the engine has rotated it, leave parent_token_name out", cfg.ParentIdentity, cfg.ParentTokenName)
	}

	return identity.ID, token, nil
}

// checkParentToken checks the names in cfg and sets the expiry. A 400 means that
// the names are wrong, and any other error that Grafana did not say.
func (b *backend) checkParentToken(ctx context.Context, cfg *config) error {
	if err := readyToRotate(cfg); err != nil {
		return errors.New(err.Error())
	}

	c, err := b.newClient(cfg)
	if err != nil {
		return err
	}

	_, token, err := c.findParent(ctx, cfg)
	if err != nil {
		return err
	}

	if token.Expires != 0 && token.Expires <= b.now().Unix() {
		return badRequest("parent_token_name: %q has expired, so it is not the token in config", cfg.ParentTokenName)
	}

	cfg.ParentExpiresAt = token.Expires
	cfg.ExpiryChecked = true

	return nil
}

// rotationDue says when the schedule wants the next rotation. An expiry can
// bring it forward: half of the life that was left when the clock started.
func (c *config) rotationDue() (time.Time, bool) {
	if c.RotationPeriod == 0 {
		return time.Time{}, false
	}

	wait := c.RotationPeriod
	if c.ParentExpiresAt != 0 {
		wait = min(wait, (c.ParentExpiresAt-c.RotationClockStart)/2)
	}

	return time.Unix(c.RotationClockStart+wait, 0), true
}

// rotateIfDue is for the periodic task, which holds no lock. It leaves the
// config that is stored at the end in cfg.
func (b *backend) rotateIfDue(ctx context.Context, s logical.Storage, cfg *config) {
	if !b.configMu.TryLock() {
		// A config write or rotation is running. The next run will do.
		return
	}
	defer b.configMu.Unlock()

	latest, err := getConfig(ctx, s)
	if err != nil || latest == nil {
		return
	}

	if !latest.ExpiryChecked && readyToRotate(latest) == nil {
		if err := b.checkParentToken(ctx, latest); err != nil {
			b.Logger().Warn("could not look up the parent token; will try again", "name", latest.ParentTokenName, "error", err)
		} else if err := putJSON(ctx, s, configKey, latest); err != nil {
			b.Logger().Warn("could not store the expiry of the parent token", "error", err)
		}
	}

	*cfg = *latest

	now := b.now()

	due, scheduled := latest.rotationDue()
	if !scheduled || latest.Retiring != nil || now.Before(due) || now.Before(b.rotateAfter) {
		return
	}

	if _, err := b.rotate(ctx, s, true); err != nil {
		b.rotateAfter = b.now().Add(rotationRetry)
		b.Logger().Warn("could not rotate the parent token; will try again in ten minutes", "name", latest.ParentTokenName, "error", err)
	}

	if latest, err = getConfig(ctx, s); err == nil && latest != nil {
		*cfg = *latest
	}
}

// tryParent makes the same call the parent needs for the next rotation. Grafana
// can take a moment to accept a new token.
func (b *backend) tryParent(ctx context.Context, cfg *config, t target, identityID string) error {
	c, err := b.newClient(cfg)
	if err != nil {
		return err
	}

	return c.retryOn(ctx, http.StatusUnauthorized, func() error {
		_, err := c.findToken(ctx, t, identityID, cfg.ParentTokenName)

		return err
	})
}

// finishRotation is retire for the periodic task, which holds no lock.
func (b *backend) finishRotation(ctx context.Context, s logical.Storage, cfg *config) error {
	if !b.configMu.TryLock() {
		// A config write or rotation is running. The next run will do.
		return nil
	}
	defer b.configMu.Unlock()

	latest, err := getConfig(ctx, s)
	if err != nil || latest == nil || latest.Retiring == nil {
		return err
	}

	if b.now().Unix() < latest.Retiring.DeleteAfter {
		return nil
	}

	if err := b.retire(ctx, s, latest); err != nil {
		return err
	}

	*cfg = *latest

	return nil
}

// retire deletes the token that a rotation replaced. It runs with configMu held.
func (b *backend) retire(ctx context.Context, s logical.Storage, cfg *config) error {
	old := cfg.Retiring

	// The operator may have put the old token back by hand.
	if old.TokenName != cfg.ParentTokenName {
		c, err := b.newClient(cfg)
		if err != nil {
			return err
		}

		t := cfg.parentTarget()
		t.Region = old.Region

		if err := c.deleteTokenByName(ctx, t, old.IdentityID, old.TokenName); err != nil {
			return err
		}
	}

	next := *cfg
	next.Retiring = nil

	if err := putJSON(ctx, s, configKey, &next); err != nil {
		return err
	}

	*cfg = next

	return nil
}
