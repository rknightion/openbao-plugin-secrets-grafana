package grafanasecrets

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const healthInterval = 10 * time.Minute

// health times the checks of the parent credential by the periodic task.
type health struct {
	mu   sync.Mutex
	next time.Time
}

func (h *health) checkSoon() {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.next = time.Time{}
}

// noticed brings the next check forward if Grafana refused the credential.
func (h *health) noticed(err error) {
	if statusOf(err) == http.StatusUnauthorized {
		h.checkSoon()
	}
}

// due reports whether it is time for a check, and books the next one.
func (h *health) due(now time.Time, interval time.Duration) bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	if interval == 0 || now.Before(h.next) {
		return false
	}

	h.next = now.Add(interval)

	return true
}

func (b *backend) pathConfigCheck() *framework.Path {
	return &framework.Path{
		Pattern: "config/check$",
		Operations: map[logical.Operation]framework.OperationHandler{
			// The active node has the gauge that this sets.
			logical.ReadOperation: &framework.PathOperation{Callback: knownFieldsOnly(b.configCheck), ForwardPerformanceStandby: true},
		},
		HelpSynopsis:    "Try the parent credential now.",
		HelpDescription: "Fails if Grafana does not accept the parent credential. The engine also checks about every ten minutes, for the metric parent_usable.",
	}
}

func (b *backend) configCheck(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	cfg, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}

	if cfg == nil {
		return nil, errNoConfig()
	}

	note, err := b.checkHealth(ctx, cfg)
	if err != nil {
		return nil, codedError(err)
	}

	resp := &logical.Response{Data: map[string]any{"usable": true}}
	if note != "" {
		resp.AddWarning(note)
	}

	if cfg.namesParent() {
		if err := b.checkParentToken(ctx, cfg); err != nil {
			resp.AddWarning("the parent cannot be rotated: " + err.Error())
		}
	}

	if cfg.Retiring != nil {
		resp.Data["retiring_token_name"] = cfg.Retiring.TokenName
	}

	if cfg.ParentExpiresAt != 0 {
		resp.Data["parent_expires_at"] = timestamp(cfg.ParentExpiresAt)
	}

	if due, ok := cfg.rotationDue(); ok {
		resp.Data["rotation_due"] = timestamp(due.Unix())
	}

	return resp, nil
}

// checkHealthIfDue is for the periodic task. cfg may be nil.
func (b *backend) checkHealthIfDue(ctx context.Context, cfg *config) {
	if cfg == nil {
		b.metrics.usable.Reset()
		b.health.checkSoon()

		return
	}

	if !b.health.due(b.now(), b.healthInterval) {
		return
	}

	if _, err := b.checkHealth(ctx, cfg); err != nil {
		b.Logger().Warn("the parent credential is not usable; will check again in ten minutes", "error", err)
	}
}

func (b *backend) checkHealth(ctx context.Context, cfg *config) (string, error) {
	note, err := b.probe(ctx, cfg)
	if err == nil && note != "" && cfg.Mode == modeGrafana {
		// In grafana mode, the health check requires service account read access.
		err = &apiError{Operation: "find_account", Status: http.StatusForbidden, Message: note}
	}

	value := 1.0
	if err != nil {
		value = 0
	}

	b.metrics.usable.WithLabelValues().Set(value)

	return note, err
}

// probe calls Grafana with the parent credential. The note says what it cannot
// do, if anything.
func (b *backend) probe(ctx context.Context, cfg *config) (string, error) {
	c, err := b.newClient(cfg)
	if err != nil {
		return "", err
	}

	const nobody = "openbao-connection-check"

	if cfg.Mode == modeCloud && cfg.Region == "" {
		// Access policies need a region. This call needs no scope: the Cloud API
		// answers 401 for a bad token, and 409 for a good one, because it knows
		// no such stack.
		err := c.do(ctx, "find_stack", http.MethodGet, stackPath(nobody), nil, nil, nil)
		if status := statusOf(err); err == nil || status == http.StatusConflict || status == http.StatusForbidden || status == http.StatusNotFound {
			return "the credential works; whether it can read access policies was not checked, because region is not set", nil
		}

		return "", err
	}

	_, err = c.findIdentity(ctx, cfg.parentTarget(), nobody)

	switch {
	case statusOf(err) == http.StatusForbidden && cfg.Mode == modeCloud:
		return "the credential works but cannot read access policies; roles using an existing policy, cleanup of created policies and parent rotation will fail. " +
			"Whether it can issue tokens for new policies or service accounts was not checked", nil
	case statusOf(err) == http.StatusForbidden:
		return "the credential works but cannot read service accounts; roles using an existing account, cleanup of created accounts and parent rotation will fail. " +
			"Whether it can issue tokens for new accounts was not checked", nil
	}

	return "", err
}
