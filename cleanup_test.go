package grafanasecrets

import (
	"context"
	"errors"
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
	m.wantMetric("openbao_grafana_cleanup_overdue 1")

	delete(m.fake.status, "DELETE identity")
	m.periodic()
	m.wantNames(place)
	m.wantRecords(0)

	// OpenBao may still try the lease.
	if _, err := m.revoke(lease); err != nil {
		t.Fatal(err)
	}
}

type countedCleanupList struct {
	logical.Storage
	lists int
}

func (s *countedCleanupList) List(ctx context.Context, prefix string) ([]string, error) {
	if prefix == cleanupPrefix {
		s.lists++
	}

	return s.Storage.List(ctx, prefix)
}

func TestOrdinaryRevocationsBoundCleanupLists(t *testing.T) {
	m := newMount(t).grafana()
	m.write("role/r", map[string]any{"basic_role": "Viewer"})
	leases := []*logical.Response{m.issue("r"), m.issue("r"), m.issue("r"), m.issue("r")}
	s := &countedCleanupList{Storage: m.storage}

	for _, lease := range leases {
		if _, err := m.b.HandleRequest(t.Context(), &logical.Request{
			Operation: logical.RevokeOperation, Secret: lease.Secret, Storage: s,
		}); err != nil {
			t.Fatal(err)
		}
	}

	m.wantNames("")
	m.wantRecords(0)
	if s.lists > 1 {
		t.Fatalf("%d cleanup lists for %d ordinary revocations, want at most one cold scan", s.lists, len(leases))
	}
}

type unavailableCleanupList struct{ logical.Storage }

func (unavailableCleanupList) List(context.Context, string) ([]string, error) {
	return nil, logical.ErrReadOnly
}

func TestRetryAfterFailedCleanupLink(t *testing.T) {
	for _, finish := range []string{"revoke", "dismiss", "immediate", "periodic", "storage error", "restart"} {
		t.Run(finish, func(t *testing.T) {
			m := newMount(t).grafana()
			m.write("role/r", map[string]any{"basic_role": "Viewer"})
			lease := m.issue("r")
			name := lease.Data["token_name"].(string)
			m.fake.status["DELETE identity"] = http.StatusForbidden

			refused := false
			m.storage.refusePut = func(key string) error {
				if key == lease.Secret.InternalData["cleanup_key"] {
					refused = true
					return logical.ErrReadOnly
				}

				return nil
			}
			if _, err := m.revoke(lease); err == nil || !refused {
				t.Fatalf("revoke: %v, refused link: %v", err, refused)
			}
			m.storage.refusePut = nil
			m.wantRecords(2)

			m.clock = m.clock.Add(time.Minute)
			if finish == "storage error" {
				delete(m.fake.status, "DELETE identity")
				_, err := m.b.HandleRequest(t.Context(), &logical.Request{
					Operation: logical.RevokeOperation, Secret: lease.Secret, Storage: unavailableCleanupList{m.storage},
				})
				if !errors.Is(err, logical.ErrReadOnly) {
					t.Fatalf("revoke: got %v, want read-only error", err)
				}
				m.wantRecords(2)
				m.periodic()
				m.wantRecords(0)

				return
			}

			if finish == "restart" {
				m.b = newMount(t).b
				m.b.now = func() time.Time { return m.clock }
			}

			if finish == "immediate" || finish == "periodic" || finish == "restart" {
				delete(m.fake.status, "DELETE identity")
				if finish == "periodic" {
					m.periodic()
				} else if _, err := m.revoke(lease); err != nil {
					t.Fatal(err)
				}
				m.wantNames("")
				m.wantRecords(0)

				return
			}

			if _, err := m.revoke(lease); err == nil {
				t.Fatal("retry succeeded while Grafana still refused deletion")
			}
			if got := m.overdue(); len(got) != 1 || got[name]["overdue_since"] != "2026-01-01T12:00:00Z" {
				t.Fatalf("overdue after retry: %v", got)
			}

			if finish == "dismiss" {
				m.do(logical.DeleteOperation, "cleanup/"+name, nil)
				m.wantNames("", name, name+"/"+name)
			} else {
				delete(m.fake.status, "DELETE identity")
				if _, err := m.revoke(lease); err != nil {
					t.Fatal(err)
				}
				m.wantNames("")
			}
			m.wantRecords(0)
		})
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

func TestOneStuckRecordDoesNotStopTheOthers(t *testing.T) {
	m := newMount(t).grafana()
	m.write("role/r", map[string]any{"basic_role": "Viewer"})
	m.fake.seed("", "ci")
	m.write("role/stuck", map[string]any{"service_account": "ci"})

	// The oldest record is the only one whose cleanup lists tokens.
	m.issue("stuck")
	m.clock = m.clock.Add(time.Second)

	for range 3 {
		m.issue("r")
	}

	m.fake.status["GET token"] = http.StatusForbidden
	m.after(2 * time.Hour)
	m.wantRecords(4)
	m.after(time.Minute)
	m.wantRecords(1)
	m.wantMetric("openbao_grafana_cleanup_overdue 1")
}

// A copy that is due now must not drop out before the token itself has ended.
func TestLongLivedTokenIsNotGivenUpEarly(t *testing.T) {
	const day = 24 * time.Hour

	m := newMount(t).grafana()
	m.b.System().(*logical.StaticSystemView).MaxLeaseTTLVal = 100 * day
	m.write("role/r", map[string]any{"basic_role": "Viewer", "ttl": "1440h"})
	lease := m.issue("r")

	m.fake.status["DELETE identity"] = http.StatusForbidden

	if _, err := m.revoke(lease); err == nil {
		t.Fatal("no error")
	}

	m.after(45 * day)
	m.wantRecords(2)
	m.wantMetric("openbao_grafana_cleanup_overdue 1")
	m.after(46 * day)
	m.wantRecords(0)

	if !strings.Contains(m.logs.String(), "giving up on a cleanup") {
		t.Error("nothing in the log")
	}

	// The same for a parent that a failed rotation left.
	m, _ = rotatable(t, modeGrafana)
	m.write("config", map[string]any{"parent_ttl": "2160h"})
	m.fake.late["token"] = true

	if _, err := m.try(logical.UpdateOperation, "config/rotate-root", nil); err == nil {
		t.Fatal("no error")
	}

	m.fake.finishLate()
	clear(m.fake.late)
	m.fake.status["DELETE token"] = http.StatusForbidden
	m.after(60 * day)
	m.wantRecords(1)
}
