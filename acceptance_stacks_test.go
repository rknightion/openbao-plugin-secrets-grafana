//go:build acceptance

package grafanasecrets

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestAcceptanceEndpoints sends a log line to a real stack with nothing but what
// the engine returned. The role names the stack by its slug.
func TestAcceptanceEndpoints(t *testing.T) {
	s := newStack(t)
	_, parent := s.parent("accesspolicies:read", "accesspolicies:write", "accesspolicies:delete", "stacks:read", "stack-service-accounts:write")

	s.run(logical.UpdateOperation, "config", map[string]any{"mode": "cloud", "token": parent, "region": s.region})
	s.run(logical.UpdateOperation, "role/collector", map[string]any{
		"credential_type": "access_policy_token", "scopes": "logs:write", "realms": `[{"type":"stack","identifier":"` + s.slug + `"}]`, "ttl": "15m",
	})

	lease := s.run(logical.ReadOperation, "creds/collector", map[string]any{"ttl": "5m"})
	if lease.Secret.TTL != 5*time.Minute {
		t.Errorf("lease of %v", lease.Secret.TTL)
	}

	now := time.Now().UnixNano()

	for service, body := range map[string]string{
		"loki": fmt.Sprintf(`{"streams":[{"stream":{"service_name":"obao-acceptance"},"values":[["%d","loki"]]}]}`, now),
		"otlp": fmt.Sprintf(`{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"obao-acceptance"}}]},"scopeLogs":[{"logRecords":[{"timeUnixNano":"%d","body":{"stringValue":"otlp"}}]}]}]}`, now),
	} {
		address, _ := lease.Data[service+"_url"].(string)
		path := map[string]string{"loki": "/loki/api/v1/push", "otlp": "/v1/logs"}[service]
		status := 0

		// A new access policy token can take a moment to reach these services.
		for range 15 {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, address+path, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}

			req.Header.Set("Content-Type", "application/json")
			req.SetBasicAuth(lease.Data[service+"_username"].(string), lease.Data["token"].(string))

			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}

			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()

			if status = resp.StatusCode; status < 300 {
				break
			}

			time.Sleep(time.Second)
		}

		if status >= 300 {
			t.Errorf("%s at %s: HTTP %d", service, address, status)
		}
	}

	s.revoke(lease)

	s.run(logical.UpdateOperation, "role/viewer", map[string]any{"basic_role": "Viewer", "stack": s.slug})

	lease = s.run(logical.ReadOperation, "creds/viewer", nil)
	if err := s.client(lease.Data["url"].(string), lease.Data["token"].(string)).do(t.Context(), "check", http.MethodGet, "/api/search", nil, nil, nil); err != nil {
		t.Error(err)
	}

	s.revoke(lease)
}
