package grafanasecrets

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	cleanupPrefix  = "cleanup/"
	cleanupBudget  = 45 * time.Second
	cleanupGiveUp  = 30 * 24 * time.Hour
	dueDigits      = 12
	outcomeSkipped = "skipped"
	maxRunErrors   = 10

	skippedOtherURL = "config points at another url"
)

var errCleanupRunning = errors.New("a cleanup is already running; try again in a minute")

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
	// nothing is set if Grafana refused to create what the record names.
	nothing bool
	// TokenExpiresAt is in Unix seconds. 0 means never, or a record from v0.1.0.
	TokenExpiresAt int64 `json:"token_expires_at,omitempty"`
	// LinkedKey joins a record to its copy that is due sooner. See queueNow.
	LinkedKey string `json:"linked_key,omitempty"`
}

// key sorts by due time.
func (r *cleanupRecord) key() string {
	return fmt.Sprintf("%s%0*d-%s", cleanupPrefix, dueDigits, r.Due, r.Name)
}

// giveUpAt is counted from the end of the token, which can be long after the
// record is due: the copy that queueNow makes is due at once.
func (r *cleanupRecord) giveUpAt() int64 {
	linked, _ := dueOf(strings.TrimPrefix(r.LinkedKey, cleanupPrefix))

	return max(r.Due, linked, r.TokenExpiresAt) + int64(cleanupGiveUp/time.Second)
}

// place says where the record's credential is, for people.
func (r *cleanupRecord) place() string {
	switch {
	case r.Stack != "":
		return "stack " + r.Stack + " at " + r.URL
	case r.Region != "":
		return "region " + r.Region + " at " + r.URL
	}

	return r.URL
}

func getRecord(ctx context.Context, s logical.Storage, key string) (*cleanupRecord, error) {
	return getJSON[cleanupRecord](ctx, s, key)
}

// A restart can leave copies whose originals have no backlink. Index only
// duplicate names on the first lookup, not all live leases on every revoke.
func (a *attempts) copyKey(ctx context.Context, s logical.Storage, name string) (string, error) {
	a.copiesMu.Lock()
	defer a.copiesMu.Unlock()

	if a.copies == nil {
		keys, err := s.List(ctx, cleanupPrefix)
		if err != nil {
			return "", err
		}

		first := make(map[string]string, len(keys))
		a.copies = make(map[string]string)
		for _, key := range keys {
			_, candidate, ok := strings.Cut(key, "-")
			if !ok {
				continue
			}

			if earlier, seen := first[candidate]; seen {
				key = min(earlier, key)
				a.copies[candidate] = cleanupPrefix + key
			}
			first[candidate] = key
		}
	}

	return a.copies[name], nil
}

func (a *attempts) invalidateCopies() {
	a.copiesMu.Lock()
	a.copies = nil
	a.copiesMu.Unlock()
}

func (b *backend) linkedKey(ctx context.Context, s logical.Storage, key string, rec *cleanupRecord) (string, error) {
	if rec.LinkedKey != "" {
		return rec.LinkedKey, nil
	}

	copyKey, err := b.attempts.copyKey(ctx, s, rec.Name)
	if err != nil || copyKey == "" {
		return "", err
	}

	// The index is only a hint. Check the link to the exact original.
	copyRec, err := getRecord(ctx, s, copyKey)
	if err != nil || copyRec == nil || copyRec.LinkedKey != key {
		return "", err
	}

	return copyKey, nil
}

// A successful lease retry may be the first request after a failed backlink.
func (b *backend) forgetLease(ctx context.Context, s logical.Storage, key string, rec *cleanupRecord) error {
	linked, err := b.linkedKey(ctx, s, key, rec)
	if err != nil {
		return err
	}

	rec.LinkedKey = linked

	return forget(ctx, s, key, rec)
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

	linked, err := b.linkedKey(ctx, s, key, rec)
	if err != nil {
		return err
	}

	if linked != "" {
		rec.LinkedKey = linked

		return putJSON(ctx, s, key, rec)
	}

	early := *rec
	early.Due = now
	early.LinkedKey = key

	// Either failed write can leave a copy without a backlink. Rebuild
	// from storage on the next lookup, just as after a restart.
	if err := putJSON(ctx, s, early.key(), &early); err != nil {
		b.attempts.invalidateCopies()
		return err
	}

	rec.LinkedKey = early.key()
	if err := putJSON(ctx, s, key, rec); err != nil {
		b.attempts.invalidateCopies()
		return err
	}

	return nil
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

// attempts remembers, on this node only, how the cleanup of each name went.
type attempts struct {
	mu     sync.Mutex
	byName map[string]attempt

	copiesMu sync.Mutex
	copies   map[string]string
}

type attempt struct {
	count   int
	at      time.Time
	message string
	// skipped says why the last run did not try this one.
	skipped string
}

func (a *attempts) get(name string) attempt {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.byName[name]
}

func (a *attempts) failed(name string, err error, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.byName[name] = attempt{count: a.byName[name].count + 1, at: now, message: err.Error()}
}

func (a *attempts) skip(name, why string) {
	a.mu.Lock()
	defer a.mu.Unlock()

	last := a.byName[name]
	last.skipped = why
	a.byName[name] = last
}

func (a *attempts) names() []string {
	a.mu.Lock()
	defer a.mu.Unlock()

	return slices.Collect(maps.Keys(a.byName))
}

func (a *attempts) forget(names []string) {
	a.mu.Lock()
	defer a.mu.Unlock()

	for _, name := range names {
		delete(a.byName, name)
	}
}

// overdue is a name whose cleanup time has come. If it has two records, key is
// the earlier one.
type overdue struct {
	key, name string
	due       int64
}

// listOverdue returns one entry for each name, oldest first.
func (b *backend) listOverdue(ctx context.Context, s logical.Storage) ([]overdue, error) {
	keys, err := s.List(ctx, cleanupPrefix)
	if err != nil {
		return nil, err
	}

	slices.Sort(keys)

	now := b.now().Unix()
	seen := map[string]bool{}

	var found []overdue

	for _, key := range keys {
		_, name, _ := strings.Cut(key, "-")
		if due, ok := dueOf(key); ok && due <= now && !seen[name] {
			seen[name] = true
			found = append(found, overdue{key: cleanupPrefix + key, name: name, due: due})
		}
	}

	return found, nil
}

func dueOf(name string) (int64, bool) {
	digits, _, found := strings.Cut(name, "-")
	if !found {
		return 0, false
	}

	due, err := strconv.ParseInt(digits, 10, 64)

	return due, err == nil
}

// periodic runs about once a minute on the active node.
func (b *backend) periodic(ctx context.Context, req *logical.Request) error {
	cfg, err := getConfig(ctx, req.Storage)
	if err != nil {
		return err
	}

	if cfg != nil {
		limited, cancel := context.WithTimeout(ctx, cleanupBudget)
		b.rotateIfDue(limited, req.Storage, cfg)
		cancel()
	}

	b.metrics.parent(cfg)
	b.checkHealthIfDue(ctx, cfg)

	if _, err := b.cleanAll(ctx, req.Storage); !errors.Is(err, errCleanupRunning) {
		return err
	}

	return nil
}

// cleanupRun is one pass over everything that is overdue.
type cleanupRun struct {
	cleaned, skipped, remaining int

	gaveUp   []string
	errors   map[string]string // from a name to its error, each error once
	timedOut bool
	retiring string

	// failing holds the error that stopped the work on a target.
	failing map[target]string
}

func (r *cleanupRun) note(name, message string) {
	if len(r.errors) == maxRunErrors {
		return
	}

	for _, known := range r.errors {
		if known == message {
			return
		}
	}

	r.errors[name] = message
}

// cleanAll deletes what is overdue, for the periodic task and cleanup/retry.
// The time limit is for calls to Grafana. Storage uses ctx itself, so that the
// result of the last call is not lost.
func (b *backend) cleanAll(ctx context.Context, s logical.Storage) (*cleanupRun, error) {
	if !b.cleanMu.TryLock() {
		return nil, errCleanupRunning
	}
	defer b.cleanMu.Unlock()

	limited, cancel := context.WithTimeout(ctx, cleanupBudget)
	defer cancel()

	cfg, err := getConfig(ctx, s)
	if err != nil {
		return nil, err
	}

	run := &cleanupRun{errors: map[string]string{}, failing: map[target]string{}}

	if cfg != nil && cfg.Retiring != nil {
		if err := b.finishRotation(limited, s, cfg); errors.Is(err, logical.ErrReadOnly) {
			return nil, err
		} else if err != nil {
			b.Logger().Warn("could not delete the old parent token; will try again", "name", cfg.Retiring.TokenName, "error", err)
			run.note(cfg.Retiring.TokenName, err.Error())
		}

		if cfg.Retiring != nil {
			run.retiring = cfg.Retiring.TokenName
		}
	}

	if cfg != nil && cfg.Retiring != nil && b.now().Unix() >= cfg.Retiring.DeleteAfter {
		b.metrics.retirementOverdue.Set(1)
	} else {
		b.metrics.retirementOverdue.Set(0)
	}

	// Taken before the list, so that a failure noted from now on is kept.
	noted := b.attempts.names()

	due, err := b.listOverdue(ctx, s)
	if err != nil {
		return nil, err
	}

	// What failed last goes behind what did not get its turn, so that one
	// record that always fails cannot hold up the others.
	tried := map[string]time.Time{}
	for _, o := range due {
		tried[o.name] = b.attempts.get(o.name).at
	}

	slices.SortStableFunc(due, func(x, y overdue) int { return tried[x.name].Compare(tried[y.name]) })

	left := map[string]bool{}

	for _, o := range due {
		done, err := b.runRecord(ctx, limited, s, cfg, o.key, run)
		if err != nil {
			return nil, err
		}

		left[o.name] = !done
	}

	b.attempts.forget(slices.DeleteFunc(noted, func(name string) bool { return left[name] }))
	b.metrics.overdue.Set(float64(run.remaining))

	return run, nil
}

// runRecord tries one record and reports whether it is dealt with. The error is
// for storage failures, and for a caller that has gone away.
func (b *backend) runRecord(ctx, limited context.Context, s logical.Storage, cfg *config, key string, run *cleanupRun) (bool, error) {
	rec, err := getRecord(ctx, s, key)
	if err != nil {
		return false, err
	}

	if rec == nil {
		// A revocation finished first.
		run.cleaned++

		return true, nil
	}

	elsewhere := cfg == nil || cfg.URL != rec.URL

	if why := run.reasonToSkip(limited, cfg, rec); why != "" {
		b.attempts.skip(rec.Name, why)
		b.metrics.cleanup.WithLabelValues(rec.Type, outcomeSkipped).Inc()

		if !elsewhere || b.now().Unix() < rec.giveUpAt() {
			run.skipped++
			run.remaining++

			return false, nil
		}

		return true, b.giveUp(ctx, s, key, rec, run)
	}

	err = b.cleanUp(limited, cfg, rec)
	if err != nil && ctx.Err() != nil {
		return false, ctx.Err()
	}

	b.metrics.cleanup.WithLabelValues(rec.Type, outcome(err)).Inc()

	if err == nil {
		b.Logger().Debug("cleaned up", "name", rec.Name)

		run.cleaned++

		return true, forget(ctx, s, key, rec)
	}

	b.Logger().Warn("cleanup failed; will try again", "name", rec.Name, "error", err)
	b.attempts.failed(rec.Name, err, b.now())
	run.note(rec.Name, err.Error())

	if affectsAll(err) {
		run.failing[rec.target] = err.Error()
	}

	if b.now().Unix() < rec.giveUpAt() {
		run.remaining++

		return false, nil
	}

	return true, b.giveUp(ctx, s, key, rec, run)
}

func (r *cleanupRun) reasonToSkip(limited context.Context, cfg *config, rec *cleanupRecord) string {
	switch {
	case cfg == nil:
		return "config is missing"
	case cfg.URL != rec.URL:
		return skippedOtherURL
	case limited.Err() != nil:
		r.timedOut = true

		return "the run ran out of time"
	case r.failing[rec.target] != "":
		return "another cleanup for the same target failed: " + r.failing[rec.target]
	}

	return ""
}

func (b *backend) giveUp(ctx context.Context, s logical.Storage, key string, rec *cleanupRecord, run *cleanupRun) error {
	b.Logger().Error("giving up on a cleanup after 30 days; look for it by hand", "name", rec.Name, "place", rec.place())
	run.gaveUp = append(run.gaveUp, rec.Name+" in "+rec.place())

	return forget(ctx, s, key, rec)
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
