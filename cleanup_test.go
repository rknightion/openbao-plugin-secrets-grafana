package grafanasecrets

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func TestFailedRevocationIsRetriedByThePeriodicTask(t *testing.T) {
	m := newMount(t).cloud()
	m.write("role/r", map[string]any{"credential_type": "access_policy_token", "scopes": "metrics:write", "realms": stackRealm, "max_ttl": "72h"})
	lease := m.issue("r")

	m.fake.status["DELETE identity"] = http.StatusTooManyRequests

	for range 6 {
		if _, err := m.revoke(lease); err == nil || !strings.Contains(err.Error(), "retry after 60") {
			t.Fatalf("got %v", err)
		}

		m.clock = m.clock.Add(time.Minute)
	}

	m.wantRecords(2)
	m.periodic()
	m.wantRecords(2)

	delete(m.fake.status, "DELETE identity")
	m.periodic()
	m.wantNames(place)
	m.wantRecords(0)

	// OpenBao may still try the lease.
	if _, err := m.revoke(lease); err != nil {
		t.Fatal(err)
	}
}

func TestOneBrokenStackDoesNotStopTheOthers(t *testing.T) {
	m := newMount(t).cloud()

	for _, stack := range []string{"broken", "healthy"} {
		m.write("role/"+stack, map[string]any{"basic_role": "Viewer", "stack": stack})
	}

	for range 3 {
		m.issue("broken")
	}

	m.issue("healthy")

	m.fake.status["ANY broken"] = http.StatusBadGateway
	m.clock = m.clock.Add(2 * time.Hour)
	calls := m.fake.callCount()
	m.periodic()

	m.wantNames("healthy")
	m.wantRecords(3)

	// One call to the broken stack, a search and a delete on the other.
	if got := m.fake.callCount() - calls; got != 3 {
		t.Errorf("%d calls", got)
	}

	body := string(m.do(logical.ReadOperation, "metrics", nil).Data[logical.HTTPRawBody].([]byte))
	if !strings.Contains(body, "openbao_grafana_cleanup_overdue 3") {
		t.Error("the gauge does not show 3 overdue records")
	}
}

func TestChangedURL(t *testing.T) {
	m := newMount(t).grafana()
	m.write("role/r", map[string]any{"basic_role": "Viewer"})
	lease := m.issue("r")

	resp := m.write("config", map[string]any{"url": "https://other.example.com", "token": "x", "verify_connection": false})
	if !strings.Contains(strings.Join(resp.Warnings, "\n"), "url changed") {
		t.Errorf("warnings: %v", resp.Warnings)
	}

	calls := m.fake.callCount()

	resp, err := m.revoke(lease)
	if err != nil || len(resp.Warnings) != 1 {
		t.Fatalf("got %v, %v", resp, err)
	}

	m.periodic()

	if m.fake.callCount() != calls {
		t.Error("called the old Grafana")
	}

	m.grafana()
	m.periodic()
	m.wantNames("")
	m.wantRecords(0)
}

func TestGivesUpAfterThirtyDays(t *testing.T) {
	m := newMount(t).grafana()
	m.write("role/r", map[string]any{"basic_role": "Viewer"})
	m.issue("r")
	m.fake.status["GET identity"] = http.StatusForbidden

	m.clock = m.clock.Add(30 * 24 * time.Hour)
	m.periodic()
	m.wantRecords(1)

	m.clock = m.clock.Add(2 * time.Hour)
	m.periodic()
	m.wantRecords(0)

	if !strings.Contains(m.logs.String(), "giving up on a cleanup") {
		t.Error("nothing in the log")
	}
}

func TestASearchThatIsCutShortProvesNothing(t *testing.T) {
	for name, role := range map[string]map[string]any{
		"account":         {"basic_role": "Viewer", "stack": "example"},
		"policy":          {"credential_type": "access_policy_token", "scopes": "metrics:write", "realms": stackRealm},
		"attached policy": {"credential_type": "access_policy_token", "access_policy": "writer"},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMount(t).cloud()
			m.fake.seed(place, "writer")
			m.write("role/r", role)
			lease := m.issue("r")

			m.fake.cutShort = true

			if _, err := m.revoke(lease); err == nil {
				t.Fatal("took an incomplete search as proof that the credential is gone")
			}

			m.fake.cutShort = false
			m.periodic()
			m.wantNames("example")
			m.wantNames(place, "writer")
			m.wantRecords(0)
		})
	}
}
