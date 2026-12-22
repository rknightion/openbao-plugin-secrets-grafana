package grafanasecrets

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	cleanupPrefix  = "cleanup/"
	cleanupBudget  = 45 * time.Second
	cleanupGiveUp  = 30 * 24 * time.Hour
	dueDigits      = 12
	outcomeSkipped = "skipped"
)

// cleanupRecord says: after Due, nothing with this name may exist here. It is
// stored before the thing is created, and deleted when it is confirmed gone.
type cleanupRecord struct {
	target

	Name string `json:"name"`
	Due  int64  `json:"due"`
	URL  string `json:"url"`
	// IdentityID is the existing identity that the token belongs to. Empty
	// means that the identity itself was created, under Name.
	IdentityID string `json:"identity_id,omitempty"`
	// LinkedKey joins a record to its copy that is due sooner. See queueNow.
	LinkedKey string `json:"linked_key,omitempty"`
}

// key sorts by due time.
func (r *cleanupRecord) key() string {
	return fmt.Sprintf("%s%0*d-%s", cleanupPrefix, dueDigits, r.Due, r.Name)
}

func getRecord(ctx context.Context, s logical.Storage, key string) (*cleanupRecord, error) {
	return getJSON[cleanupRecord](ctx, s, key)
}

// forget deletes a record and the one it is linked to.
func forget(ctx context.Context, s logical.Storage, key string, rec *cleanupRecord) error {
	if rec.LinkedKey != "" {
		if err := s.Delete(ctx, rec.LinkedKey); err != nil {
			return err
		}
	}

	return s.Delete(ctx, key)
}

// queueNow makes the periodic task try a record at its next run. It stores a
// copy that is due now, and keeps the original for OpenBao's own retries.
func (b *backend) queueNow(ctx context.Context, s logical.Storage, key string, rec *cleanupRecord) error {
	now := b.now().Unix()
	if rec.LinkedKey != "" || rec.Due <= now {
		return nil
	}

	early := *rec
	early.Due = now
	early.LinkedKey = key

	if err := putJSON(ctx, s, early.key(), &early); err != nil {
		return err
	}

	rec.LinkedKey = early.key()

	return putJSON(ctx, s, key, rec)
}

// cleanUp makes sure that what the record names does not exist. It returns nil
// only if that is confirmed.
func (b *backend) cleanUp(ctx context.Context, cfg *config, rec *cleanupRecord) error {
	if cfg.tracksParent(rec) {
		// A rotation that stopped just after it changed the config.
		return nil
	}

	c, err := b.newClient(cfg)
	if err != nil {
		return err
	}

	if rec.IdentityID != "" {
		return c.deleteTokenByName(ctx, rec.target, rec.IdentityID, rec.Name)
	}

	identity, err := c.findIdentity(ctx, rec.target, rec.Name)
	if err != nil || identity == nil {
		return err
	}

	return c.deleteIdentity(ctx, rec.target, identity.ID)
}

// tracksParent reports whether the record names the parent, or a token that
// retire will delete when its time comes.
func (c *config) tracksParent(rec *cleanupRecord) bool {
	t := c.parentTarget()
	if rec.target == t && rec.Name == c.ParentTokenName {
		return true
	}

	if c.Retiring == nil {
		return false
	}

	t.Region = c.Retiring.Region

	return rec.target == t && rec.Name == c.Retiring.TokenName
}

// deleteTokenByName removes a token from an existing identity.
func (c *client) deleteTokenByName(ctx context.Context, t target, identityID, name string) error {
	token, err := c.findToken(ctx, t, identityID, name)
	if statusOf(err) == http.StatusNotFound {
		// Either the identity is gone, and its tokens with it, or the address
		// is wrong. A search that works rules out the second.
		_, err = c.findIdentity(ctx, t, name)

		return err
	}

	if err != nil || token == nil {
		return err
	}

	return c.deleteToken(ctx, t, identityID, token.ID)
}

// periodic runs about once a minute on the active node.
func (b *backend) periodic(ctx context.Context, req *logical.Request) error {
	ctx, cancel := context.WithTimeout(ctx, cleanupBudget)
	defer cancel()

	cfg, err := getConfig(ctx, req.Storage)
	if err != nil {
		return err
	}

	if cfg != nil && cfg.Retiring != nil {
		if err := b.finishRotation(ctx, req.Storage, cfg); err != nil {
			b.Logger().Warn("could not delete the old parent token; will try again", "name", cfg.Retiring.TokenName, "error", err)
		}
	}

	if cfg != nil {
		b.rotateIfDue(ctx, req.Storage, cfg)
	}

	b.metrics.parent(cfg)

	keys, err := b.dueRecords(ctx, req.Storage)
	if err != nil {
		return err
	}

	left := 0
	failing := map[target]bool{}

	for _, key := range keys {
		done, err := b.runRecord(ctx, req.Storage, cfg, key, failing)
		if err != nil {
			return err
		}

		if !done {
			left++
		}
	}

	b.metrics.overdue.Set(float64(left))

	return nil
}

// dueRecords lists the keys whose time has come, oldest first.
func (b *backend) dueRecords(ctx context.Context, s logical.Storage) ([]string, error) {
	names, err := s.List(ctx, cleanupPrefix)
	if err != nil {
		return nil, err
	}

	slices.Sort(names)

	now := b.now().Unix()

	var keys []string

	for _, name := range names {
		if due, ok := dueOf(name); ok && due <= now {
			keys = append(keys, cleanupPrefix+name)
		}
	}

	return keys, nil
}

func dueOf(name string) (int64, bool) {
	digits, _, found := strings.Cut(name, "-")
	if !found {
		return 0, false
	}

	due, err := strconv.ParseInt(digits, 10, 64)

	return due, err == nil
}

// runRecord tries one record and reports whether it is dealt with. The error is
// for storage failures only.
func (b *backend) runRecord(ctx context.Context, s logical.Storage, cfg *config, key string, failing map[target]bool) (bool, error) {
	if ctx.Err() != nil {
		// Out of time. The next run starts with the oldest again.
		return false, nil
	}

	rec, err := getRecord(ctx, s, key)
	if err != nil {
		return false, err
	}

	if rec == nil {
		// Its linked record finished first.
		return true, nil
	}

	result := outcomeSkipped

	if cfg != nil && cfg.URL == rec.URL && !failing[rec.target] {
		err := b.cleanUp(ctx, cfg, rec)
		if err == nil {
			b.metrics.cleanup.WithLabelValues(rec.Type, outcome(nil)).Inc()
			b.Logger().Debug("cleaned up", "name", rec.Name)

			return true, forget(ctx, s, key, rec)
		}

		result = outcome(err)
		failing[rec.target] = affectsAll(err)

		b.Logger().Warn("cleanup failed; will try again", "name", rec.Name, "error", err)
	}

	b.metrics.cleanup.WithLabelValues(rec.Type, result).Inc()

	if b.now().Unix()-rec.Due < int64(cleanupGiveUp/time.Second) {
		return false, nil
	}

	b.Logger().Error("giving up on a cleanup after 30 days; look for it by hand", "name", rec.Name, "url", rec.URL)

	return true, s.Delete(ctx, key)
}

// affectsAll reports whether a failure would meet every call to the same place.
func affectsAll(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}

	switch status := statusOf(err); status {
	case 0, http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests:
		return true
	default:
		return status >= 500
	}
}
