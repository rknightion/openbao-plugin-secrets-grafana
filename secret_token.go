package grafanasecrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const secretTokenType = "grafana_token"

func (b *backend) secretToken() *framework.Secret {
	return &framework.Secret{
		Type: secretTokenType,
		Fields: map[string]*framework.FieldSchema{
			"token": {Type: framework.TypeString, Description: "The Grafana token."},
		},
		Renew:  b.renew,
		Revoke: b.revoke,
	}
}

// renew uses the times the lease was issued with. The token's expiry in Grafana
// already covers max_ttl, so there is nothing to change there.
func (b *backend) renew(_ context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	ttl, err := internalSeconds(req.Secret, "ttl_seconds")
	if err != nil {
		return nil, err
	}

	maxTTL, err := internalSeconds(req.Secret, "max_ttl_seconds")
	if err != nil {
		return nil, err
	}

	resp := &logical.Response{Secret: req.Secret}
	resp.Secret.TTL = ttl
	resp.Secret.MaxTTL = maxTTL

	return resp, nil
}

func (b *backend) revoke(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	key, ok := req.Secret.InternalData["cleanup_key"].(string)
	if !ok {
		return nil, errors.New("the lease has no cleanup_key")
	}

	rec, err := getRecord(ctx, req.Storage, key)
	if err != nil {
		return nil, err
	}

	if rec == nil {
		// The periodic task was first.
		return nil, nil
	}

	cfg, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}

	if cfg == nil || cfg.URL != rec.URL {
		if err := b.queueNow(ctx, req.Storage, key, rec); err != nil {
			return nil, err
		}

		b.attempts.skip(rec.Name, skippedOtherURL)

		warning := fmt.Sprintf("%s was not deleted from %s, because config no longer points there; the token works until it expires", rec.Name, rec.URL)
		b.Logger().Warn(warning)
		b.metrics.revoke.WithLabelValues(rec.Type, outcomeSkipped).Inc()

		return withWarnings(nil, []string{warning}), nil
	}

	err = b.cleanUp(ctx, cfg, rec)
	b.metrics.revoke.WithLabelValues(rec.Type, outcome(err)).Inc()
	b.health.noticed(err)

	if err != nil {
		// OpenBao gives up after a few attempts. The periodic task does not.
		if queueErr := b.queueNow(ctx, req.Storage, key, rec); queueErr != nil {
			b.Logger().Warn("could not queue a failed revocation", "name", rec.Name, "error", queueErr)
		}

		b.attempts.failed(rec.Name, err, b.now())

		return nil, err
	}

	return nil, b.forgetLease(ctx, req.Storage, key, rec)
}

func internalSeconds(secret *logical.Secret, name string) (time.Duration, error) {
	switch v := secret.InternalData[name].(type) {
	case int64:
		return time.Duration(v) * time.Second, nil
	case float64:
		return time.Duration(v) * time.Second, nil
	case json.Number:
		n, err := v.Int64()

		return time.Duration(n) * time.Second, err
	}

	return 0, fmt.Errorf("the lease has no %s", name)
}
