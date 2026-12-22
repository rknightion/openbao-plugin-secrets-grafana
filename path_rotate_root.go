package grafanasecrets

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	rotationCleanupDelay = 10 * time.Minute
	parentNameRole       = "parent"
)

func (b *backend) pathRotateRoot() *framework.Path {
	return &framework.Path{
		Pattern: "config/rotate-root",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: knownFieldsOnly(b.rotateRoot), ForwardPerformanceStandby: true},
		},
		HelpSynopsis: "Replace the parent token.",
		HelpDescription: "Creates a new token for the same service account or access policy, stores it, and deletes the old one. " +
			"Needs parent_identity and parent_token_name in config. The new token has no expiry.",
	}
}

func (b *backend) rotateRoot(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	b.configMu.Lock()
	defer b.configMu.Unlock()

	resp, err := b.rotate(ctx, req.Storage)
	b.metrics.rotate.WithLabelValues(outcome(err)).Inc()

	return resp, codedError(err)
}

// rotate runs with configMu held.
func (b *backend) rotate(ctx context.Context, s logical.Storage) (*logical.Response, error) {
	cfg, err := getConfig(ctx, s)
	if err != nil {
		return nil, err
	}

	if err := readyToRotate(cfg); err != nil {
		return nil, err
	}

	t := cfg.parentTarget()

	c, err := b.newClient(cfg)
	if err != nil {
		return nil, err
	}

	identity, err := c.findIdentity(ctx, t, cfg.ParentIdentity)
	if err != nil {
		return nil, err
	}

	if identity == nil {
		return nil, badRequest("parent_identity: Grafana has nothing named %q", cfg.ParentIdentity)
	}

	current, err := c.findToken(ctx, t, identity.ID, cfg.ParentTokenName)
	if err != nil {
		return nil, err
	}

	if current == nil {
		return nil, badRequest("parent_token_name: %q has no token named %q", cfg.ParentIdentity, cfg.ParentTokenName)
	}

	now := b.now()
	rec := &cleanupRecord{
		Name:       newName(parentNameRole),
		Due:        now.Add(rotationCleanupDelay).Unix(),
		URL:        cfg.URL,
		IdentityID: identity.ID,
		target:     t,
	}
	key := rec.key()

	if err := putJSON(ctx, s, key, rec); err != nil {
		return nil, err
	}

	_, value, err := c.createToken(ctx, t, identity.ID, rec.Name, 0, now)
	if err != nil {
		b.undo(ctx, s, cfg, key, rec, err)

		if statusOf(err) == http.StatusBadRequest {
			return nil, fmt.Errorf("%w; the new parent token has no expiry, which a Grafana that limits token lifetimes refuses", err)
		}

		return nil, err
	}

	next := *cfg
	next.Token = value
	next.ParentTokenName = rec.Name
	next.Retiring = &retiring{TokenName: cfg.ParentTokenName, IdentityID: identity.ID, Region: t.Region}

	if err := b.tryParent(ctx, &next, t, identity.ID); err != nil {
		b.undo(ctx, s, cfg, key, rec, err)

		return nil, fmt.Errorf("the new token does not work, so the old one stays: %w", err)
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

	if err := b.retire(ctx, s, &next); err != nil {
		resp.AddWarning(fmt.Sprintf("the new token is in use, but the old one (%s) is not deleted yet and will be tried again every minute: %s", cfg.ParentTokenName, err))
	}

	return resp, nil
}

func readyToRotate(cfg *config) error {
	switch {
	case cfg == nil:
		return errNoConfig()
	case cfg.Retiring != nil:
		return badRequest("the last rotation has not deleted %s yet", cfg.Retiring.TokenName)
	case cfg.ParentIdentity == "" || cfg.ParentTokenName == "":
		return badRequest("set parent_identity and parent_token_name in config first")
	case cfg.Mode == modeCloud && cfg.Region == "":
		return badRequest("set region in config first")
	}

	return nil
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
