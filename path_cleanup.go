package grafanasecrets

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const cleanupListLimit = 1000

func (b *backend) pathCleanupList() *framework.Path {
	return &framework.Path{
		Pattern: "cleanup/?$",
		Operations: map[logical.Operation]framework.OperationHandler{
			// The active node has the errors.
			logical.ListOperation: &framework.PathOperation{Callback: b.cleanupList, ForwardPerformanceStandby: true},
		},
		HelpSynopsis:    "List the credentials that should be gone from Grafana and are not.",
		HelpDescription: "Use bao list -detailed to see where each one is and why it could not be deleted.",
	}
}

func (b *backend) pathCleanupRetry() *framework.Path {
	return &framework.Path{
		Pattern: "cleanup/retry$",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: knownFieldsOnly(b.cleanupRetry), ForwardPerformanceStandby: true},
		},
		HelpSynopsis:    "Try the overdue cleanups now.",
		HelpDescription: "The engine does this by itself about once a minute.",
	}
}

func (b *backend) pathCleanupDismiss() *framework.Path {
	return &framework.Path{
		Pattern: cleanupPrefix + framework.GenericNameRegex("name"),
		Fields: map[string]*framework.FieldSchema{
			"name": {Type: framework.TypeString, Description: "The name shown in the overdue cleanup list."},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.DeleteOperation: &framework.PathOperation{Callback: knownFieldsOnly(b.cleanupDismiss), ForwardPerformanceStandby: true},
		},
		HelpSynopsis:    "Dismiss one overdue cleanup.",
		HelpDescription: "Check Grafana first. This stops retries without deleting anything from Grafana.",
	}
}

func (b *backend) cleanupDismiss(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	if !b.cleanMu.TryLock() {
		return nil, logical.CodedError(http.StatusConflict, errCleanupRunning.Error())
	}
	defer b.cleanMu.Unlock()

	due, err := b.listOverdue(ctx, req.Storage)
	if err != nil {
		return nil, err
	}

	name := d.Get("name").(string)
	for _, o := range due {
		if o.name != name {
			continue
		}

		rec, err := getRecord(ctx, req.Storage, o.key)
		if err != nil {
			return nil, err
		}

		if rec == nil {
			break
		}

		if err := forgetPair(ctx, req.Storage, o.key, rec.LinkedKey); err != nil {
			return nil, err
		}

		b.attempts.forget([]string{name})
		b.metrics.overdue.Set(float64(len(due) - 1))

		actorKey, actor := "entity_id", req.EntityID
		if actor == "" {
			actorKey, actor = "display_name", req.DisplayName
		}

		b.Logger().Warn("dismissed overdue cleanup", "name", name, "place", rec.place(), actorKey, actor, "request_id", req.ID)

		return nil, nil
	}

	return nil, logical.CodedError(http.StatusNotFound, "no overdue cleanup with that name")
}

func (b *backend) cleanupList(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	due, err := b.listOverdue(ctx, req.Storage)
	if err != nil {
		return nil, err
	}

	var warnings []string

	if total := len(due); total > cleanupListLimit {
		due = due[:cleanupListLimit]
		warnings = []string{fmt.Sprintf("this is the oldest %d of %d", cleanupListLimit, total)}
	}

	names := make([]string, 0, len(due))
	details := make(map[string]any, len(due))

	for _, o := range due {
		rec, err := getRecord(ctx, req.Storage, o.key)
		if err != nil {
			return nil, err
		}

		if rec == nil {
			continue
		}

		names = append(names, o.name)
		details[o.name] = b.describe(o, rec)
	}

	cfg, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}

	if cfg != nil && cfg.Retiring != nil {
		name := cfg.Retiring.TokenName
		info, listed := details[name].(map[string]any)
		if !listed {
			names = append(names, name)
			info = map[string]any{}
			details[name] = info
		}

		info["retiring_parent"] = true
	}

	return withWarnings(logical.ListResponseWithInfo(names, details), warnings), nil
}

func (b *backend) describe(o overdue, rec *cleanupRecord) map[string]any {
	last := b.attempts.get(o.name)

	data := map[string]any{
		"credential_type": rec.Type,
		"url":             rec.URL,
		"overdue_since":   timestamp(o.due),
		"gives_up_at":     timestamp(rec.giveUpAt()),
		"attempts":        last.count,
	}

	for name, value := range map[string]string{
		"stack":           rec.Stack,
		"region":          rec.Region,
		"last_error":      last.message,
		"skipped_because": last.skipped,
	} {
		if value != "" {
			data[name] = value
		}
	}

	if rec.TokenExpiresAt != 0 {
		data["token_expires_at"] = timestamp(rec.TokenExpiresAt)
	}

	if last.count > 0 {
		data["last_attempt"] = timestamp(last.at.Unix())
	}

	return data
}

func (b *backend) cleanupRetry(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	run, err := b.cleanAll(ctx, req.Storage)
	if errors.Is(err, errCleanupRunning) {
		return nil, logical.CodedError(http.StatusConflict, err.Error())
	}

	if err != nil {
		return nil, err
	}

	data := map[string]any{"cleaned": run.cleaned, "remaining": run.remaining, "skipped": run.skipped}

	var warnings []string

	if len(run.gaveUp) > 0 {
		data["gave_up"] = run.gaveUp

		warnings = append(warnings, "the engine no longer tracks what gave_up names, so look for it in Grafana by hand")
	}

	if len(run.errors) > 0 {
		data["errors"] = run.errors
	}

	if run.retiring != "" {
		data["retiring_token_name"] = run.retiring
	}

	if run.timedOut {
		warnings = append(warnings, "the run ran out of time; run it again for the rest")
	}

	return withWarnings(&logical.Response{Data: data}, warnings), nil
}
