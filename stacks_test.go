package grafanasecrets

import (
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	slugRealm = `[{"type":"stack","identifier":"example"}]`
	orgRealm  = `[{"type":"org","identifier":"1"}]`
	twoRealms = `[{"type":"stack","identifier":"example"},{"type":"stack","identifier":"654321"}]`
)

func createPolicyRole(realms string) map[string]any {
	return map[string]any{"credential_type": "access_policy_token", "scopes": "metrics:write", "realms": realms}
}

func TestCredentialSaysWhereToUseIt(t *testing.T) {
	collector := map[string]any{
		"stack_id": "123456",
		"otlp_url": "https://otlp.example.com/otlp", "otlp_username": "123456",
		"prometheus_url": "https://prometheus.example.com", "prometheus_username": "11",
		"loki_url": "https://loki.example.com", "loki_username": "22",
		"tempo_url": "https://tempo.example.com", "tempo_username": "33",
		"pyroscope_url": "https://pyroscope.example.com", "pyroscope_username": "44",
		"fleet_management_url": "https://fleet.example.com", "fleet_management_username": "55",
	}

	for name, tc := range map[string]struct {
		role   map[string]any
		status int
		want   map[string]any
	}{
		"account":                 {map[string]any{"basic_role": "Viewer", "stack": "example"}, 0, map[string]any{"url": "STACK"}},
		"account, no permission":  {map[string]any{"basic_role": "Viewer", "stack": "example"}, http.StatusForbidden, nil},
		"policy by ID":            {createPolicyRole(stackRealm), 0, collector},
		"policy by slug":          {createPolicyRole(slugRealm), 0, collector},
		"policy, no permission":   {createPolicyRole(stackRealm), http.StatusForbidden, nil},
		"policy for an org":       {createPolicyRole(orgRealm), 0, nil},
		"policy for two stacks":   {createPolicyRole(twoRealms), 0, nil},
		"policy, unknown stack":   {createPolicyRole(`[{"type":"stack","identifier":"9"}]`), 0, nil},
		"attached policy":         {map[string]any{"credential_type": "access_policy_token", "access_policy": "writer"}, 0, collector},
		"attached policy for org": {map[string]any{"credential_type": "access_policy_token", "access_policy": "org-writer"}, 0, nil},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMount(t).cloud()
			m.fake.seed(place, "writer").Body = map[string]any{"realms": []realm{{Type: "stack", Identifier: "123456"}}}
			m.fake.seed(place, "org-writer").Body = map[string]any{"realms": []realm{{Type: "org", Identifier: "1"}}}
			m.write("role/r", tc.role)
			m.fake.status["GET stack"] = tc.status

			got := maps.Clone(m.issue("r").Data)
			for _, field := range []string{"token", "token_id", "token_name", "identity_id", "credential_type", "expires_at", "stack", "region"} {
				delete(got, field)
			}

			want := maps.Clone(tc.want)
			if want["url"] == "STACK" {
				want["url"] = strings.TrimRight(m.fake.stackURL, "/")
			}

			if !maps.Equal(got, want) {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}

	m := newMount(t).grafana()
	m.write("role/r", map[string]any{"basic_role": "Viewer"})

	if got := m.issue("r").Data["url"]; got != m.fake.URL {
		t.Errorf("url %v, want %v", got, m.fake.URL)
	}
}

func TestSlugsInRealms(t *testing.T) {
	m := newMount(t).cloud()
	m.write("role/r", createPolicyRole(twoRealms))

	if got := fmt.Sprint(m.do(logical.ReadOperation, "role/r", nil).Data["realms"]); !strings.Contains(got, "example") {
		t.Errorf("the role does not keep the slug: %v", got)
	}

	m.issue("r")

	if got := fmt.Sprint(m.fake.places[place][0].Body["realms"]); !strings.Contains(got, "identifier:123456") || !strings.Contains(got, "identifier:654321") {
		t.Errorf("Grafana got %v", got)
	}

	m.write("role/typo", createPolicyRole(`[{"type":"stack","identifier":"unknown"}]`))

	if _, err := m.try(logical.ReadOperation, "creds/typo", nil); !isBadRequest(err) || !strings.Contains(err.Error(), `no stack "unknown"`) {
		t.Errorf("got %v", err)
	}

	m.fake.status["GET stack"] = http.StatusForbidden

	if _, err := m.try(logical.ReadOperation, "creds/r", nil); err == nil || !strings.Contains(err.Error(), "needs stacks:read") {
		t.Errorf("got %v", err)
	}

	m.wantRecords(1)
}

func TestPolicyStackLookupUsesResolvedRealm(t *testing.T) {
	for name, realms := range map[string]string{
		"single slug": slugRealm,
		"repeated slug": `[
			{"type":"stack","identifier":"example","labelPolicies":[{"selector":"{job=\"one\"}"}]},
			{"type":"stack","identifier":"example","labelPolicies":[{"selector":"{job=\"two\"}"}]}
		]`,
	} {
		t.Run(name, func(t *testing.T) {
			m := newMount(t).cloud()
			m.write("role/r", createPolicyRole(realms))
			data := m.issue("r").Data
			if data["stack_id"] != "123456" || data["prometheus_url"] != "https://prometheus.example.com" {
				t.Errorf("stack ID %v, Prometheus URL %v", data["stack_id"], data["prometheus_url"])
			}

			m.wantMetric(`openbao_grafana_upstream_requests_total{operation="find_stack",status="2xx"} 1`)
		})
	}
}
