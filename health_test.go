package grafanasecrets

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func TestConfigCheck(t *testing.T) {
	m, _ := rotatable(t, modeGrafana)
	m.write("config", map[string]any{"rotation_period": "24h"})
	m.fake.places[""][0].Tokens[0].Expires = m.clock.Add(100 * time.Hour)

	resp := m.do(logical.ReadOperation, "config/check", nil)
	if resp.Data["usable"] != true || resp.Data["parent_expires_at"] != "2026-01-05T16:00:00Z" || resp.Data["rotation_due"] != "2026-01-02T12:00:00Z" || len(resp.Warnings) != 0 {
		t.Errorf("got %v, warnings %v", resp.Data, resp.Warnings)
	}

	m.wantMetric("openbao_grafana_parent_usable 1")

	// Somebody renamed the account, so the token works but cannot be rotated.
	m.fake.places[""][0].Name = "renamed"

	resp = m.do(logical.ReadOperation, "config/check", nil)
	if resp.Data["usable"] != true || len(resp.Warnings) != 1 || !strings.Contains(resp.Warnings[0], "cannot be rotated") {
		t.Errorf("got %v, warnings %v", resp.Data, resp.Warnings)
	}

	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusBadGateway} {
		m.fake.status["GET identity"] = status

		if _, err := m.try(logical.ReadOperation, "config/check", nil); err == nil {
			t.Errorf("HTTP %d: no error", status)
		}

		m.wantMetric("openbao_grafana_parent_usable 0")
	}

	m = newMount(t)

	if _, err := m.try(logical.ReadOperation, "config/check", nil); !isBadRequest(err) {
		t.Errorf("got %v", err)
	}
}

// A cloud parent for service accounts only needs no region, so there is no
// access policy to look for.
func TestCheckWithoutARegion(t *testing.T) {
	m := newMount(t)
	config := map[string]any{"mode": "cloud", "url": m.fake.URL, "token": "wrong"}
	m.refuse("config", config, "HTTP 401")

	config["token"] = parentValue
	if resp := m.write("config", config); !strings.Contains(strings.Join(resp.Warnings, "\n"), "region is not set") {
		t.Errorf("warnings: %v", resp.Warnings)
	}

	m.do(logical.ReadOperation, "config/check", nil)
	m.wantMetric("openbao_grafana_parent_usable 1")
}

func TestPeriodicCheck(t *testing.T) {
	m := newMount(t).grafana()
	m.b.healthInterval = healthInterval

	if strings.Contains(m.metrics(), "openbao_grafana_parent_usable ") {
		t.Error("the gauge is there before the first check")
	}

	m.periodic()
	m.wantMetric("openbao_grafana_parent_usable 1")

	m.fake.status["GET identity"] = http.StatusUnauthorized
	calls := m.fake.callCount()
	m.after(9 * time.Minute)

	if m.fake.callCount() != calls {
		t.Error("checked again too early")
	}

	m.after(time.Minute)
	m.wantMetric("openbao_grafana_parent_usable 0")

	if !strings.Contains(m.logs.String(), "the parent credential is not usable") {
		t.Error("nothing in the log")
	}

	// After a config write, the next run checks at once.
	clear(m.fake.status)
	m.grafana()
	m.periodic()
	m.wantMetric("openbao_grafana_parent_usable 1")

	// And after a request that Grafana refused with a 401.
	m.write("role/r", map[string]any{"basic_role": "Viewer"})
	m.fake.status["ANY "] = http.StatusUnauthorized

	if _, err := m.try(logical.ReadOperation, "creds/r", nil); err == nil {
		t.Fatal("no error")
	}

	m.periodic()
	m.wantMetric("openbao_grafana_parent_usable 0")

	m.do(logical.DeleteOperation, "config", nil)
	m.periodic()

	if strings.Contains(m.metrics(), "openbao_grafana_parent_usable ") {
		t.Error("the gauge outlives the config")
	}
}

func TestCheckWithoutServiceAccountRead(t *testing.T) {
	m := newMount(t)
	m.fake.seed("", "existing")
	m.fake.status["GET identity"] = http.StatusForbidden

	resp := m.write("config", map[string]any{"url": m.fake.URL, "token": parentValue})
	m.refuse("config", map[string]any{"token": "wrong"}, "HTTP 401")
	m.write("role/existing", map[string]any{"service_account": "existing"})
	m.write("role/new", map[string]any{"basic_role": "Viewer"})

	_, err := m.try(logical.ReadOperation, "config/check", nil)
	if err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("config/check: got %v, want a failed service account read", err)
	}
	m.wantMetric("openbao_grafana_parent_usable 0")

	if _, err := m.try(logical.ReadOperation, "creds/existing", nil); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("issuing for the existing account: got %v, want a failed service account read", err)
	}
	lease := m.issue("new")
	name := lease.Data["token_name"].(string)
	m.wantNames("", "existing", name, name+"/"+name)

	for source, message := range map[string]string{"config write": strings.Join(resp.Warnings, "\n"), "config/check": err.Error()} {
		if strings.Contains(message, "cannot issue tokens") {
			t.Errorf("%s incorrectly rules out token issuance: %s", source, message)
		}
		for _, want := range []string{"cannot read service accounts", "roles using an existing account, cleanup of created accounts and parent rotation will fail", "Whether it can issue tokens for new accounts was not checked"} {
			if !strings.Contains(message, want) {
				t.Errorf("%s: got %q, want it to mention %q", source, message, want)
			}
		}
	}
}

// Denying policy reads does not prevent a role from creating a policy and token.
func TestCheckWithoutPolicyAccess(t *testing.T) {
	m := newMount(t).cloud()
	m.write("role/r", map[string]any{
		"credential_type": "access_policy_token", "scopes": "metrics:write", "realms": stackRealm,
	})
	m.fake.status["GET identity"] = http.StatusForbidden

	warn := m.do(logical.ReadOperation, "config/check", nil).Warnings
	lease := m.issue("r")
	name := lease.Data["token_name"].(string)
	m.wantNames(place, name, name+"/"+name)

	warnings := strings.Join(warn, "\n")
	if strings.Contains(warnings, "cannot issue access policy tokens") {
		t.Errorf("warning incorrectly rules out access policy token issuance: %s", warnings)
	}

	for _, want := range []string{"cannot read access policies", "roles using an existing policy, cleanup of created policies and parent rotation will fail", "Whether it can issue tokens for new policies or service accounts was not checked"} {
		if !strings.Contains(warnings, want) {
			t.Errorf("got %q, want it to mention %q", warnings, want)
		}
	}
}
