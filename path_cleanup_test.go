package grafanasecrets

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// overdue lists cleanup/ and returns the details of each entry.
func (m *mount) overdue() map[string]map[string]any {
	m.Helper()

	resp := m.do(logical.ListOperation, "cleanup/", nil)
	found := map[string]map[string]any{}

	if info, ok := resp.Data["key_info"].(map[string]any); ok {
		for name, details := range info {
			found[name] = details.(map[string]any)
		}
	}

	if keys, _ := resp.Data["keys"].([]string); len(keys) != len(found) {
		m.Fatalf("keys %v, details %v", keys, found)
	}

	return found
}

func (m *mount) retry(want string) map[string]any {
	m.Helper()

	data := m.write("cleanup/retry", nil).Data
	if got := fmt.Sprintf("%v %v %v", data["cleaned"], data["remaining"], data["skipped"]); got != want {
		m.Fatalf("cleaned, remaining, skipped: %s, want %s", got, want)
	}

	return data
}

func TestListAndRetry(t *testing.T) {
	m := newMount(t).cloud()
	m.write("role/r", map[string]any{"basic_role": "Viewer", "stack": "example"})
	first, second := m.issue("r"), m.issue("r")
	name, token := first.Data["token_name"].(string), first.Data["token"].(string)

	if found := m.overdue(); len(found) != 0 {
		t.Fatalf("live leases are listed: %v", found)
	}

	m.fake.status["DELETE identity"] = http.StatusForbidden

	for _, lease := range []*logical.Response{first, second} {
		if _, err := m.revoke(lease); err == nil {
			t.Fatal("no error")
		}
	}

	got := m.overdue()[name]
	for key, want := range map[string]any{
		"credential_type": "service_account_token", "url": m.fake.URL, "stack": "example", "attempts": 1,
		"overdue_since": "2026-01-01T12:00:00Z", "last_attempt": "2026-01-01T12:00:00Z",
		"token_expires_at": "2026-01-01T13:01:00Z", "gives_up_at": "2026-01-31T13:06:00Z",
		"last_error": "grafana: delete_account: HTTP 403: the fake was told to fail",
	} {
		if got[key] != want {
			t.Errorf("%s: %v, want %v", key, got[key], want)
		}
	}

	// Now the original records are due as well as their copies.
	m.clock = m.clock.Add(2 * time.Hour)
	data := m.retry("0 2 1")

	if errs := data["errors"].(map[string]string); len(errs) != 1 {
		t.Errorf("errors: %v", errs)
	}

	skipped := 0

	for _, details := range m.overdue() {
		if why, ok := details["skipped_because"].(string); ok {
			skipped++

			if !strings.Contains(why, "another cleanup for the same target failed: grafana: delete_account: HTTP 403") || details["attempts"] != 1 {
				t.Errorf("skipped: %v", details)
			}
		}
	}

	if skipped != 1 {
		t.Errorf("%d are marked as skipped", skipped)
	}

	if text := fmt.Sprint(data, m.overdue()); strings.Contains(text, token) || strings.Contains(text, parentValue) {
		t.Error("a response holds a token")
	}

	clear(m.fake.status)
	m.retry("2 0 0")
	m.wantRecords(0)
	m.wantNames("example")
	m.wantMetric("openbao_grafana_cleanup_overdue 0")

	if left := m.b.attempts.names(); len(left) != 0 || len(m.overdue()) != 0 {
		t.Errorf("still remembered: %v", left)
	}
}

func TestRetryReportsWhatItCannotTry(t *testing.T) {
	m := newMount(t).grafana()
	m.write("role/r", map[string]any{"basic_role": "Viewer"})
	lease := m.issue("r")
	name := lease.Data["token_name"].(string)

	m.write("config", map[string]any{"url": "https://other.example.com", "token": "x", "verify_connection": false})

	if _, err := m.revoke(lease); err != nil {
		t.Fatal(err)
	}

	if got := m.overdue()[name]["skipped_because"]; got != skippedOtherURL {
		t.Errorf("skipped_because: %v", got)
	}

	m.retry("0 1 1")
	m.do(logical.DeleteOperation, "config", nil)
	m.retry("0 1 1")

	if got := m.overdue()[name]["skipped_because"]; got != "config is missing" {
		t.Errorf("skipped_because: %v", got)
	}

	m.clock = m.clock.Add(31 * 24 * time.Hour)

	data := m.retry("0 0 0")
	if gone := data["gave_up"].([]string); len(gone) != 1 || gone[0] != name+" in "+m.fake.URL {
		t.Errorf("gave_up: %v", gone)
	}
}

func TestCleanupDismiss(t *testing.T) {
	m := newMount(t).cloud()
	m.write("role/r", map[string]any{"basic_role": "Viewer", "stack": "example"})
	first, second := m.issue("r"), m.issue("r")
	name := first.Data["token_name"].(string)
	other := second.Data["token_name"].(string)

	m.write("config", map[string]any{"url": "https://other.example.com", "token": "x", "verify_connection": false})
	for _, lease := range []*logical.Response{first, second} {
		if _, err := m.revoke(lease); err != nil {
			t.Fatal(err)
		}
	}

	m.periodic()
	m.wantRecords(4) // Revocation queued one overdue copy of each original.
	m.wantMetric("openbao_grafana_cleanup_overdue 2")
	calls := m.fake.callCount()

	if _, err := m.b.HandleRequest(t.Context(), &logical.Request{
		Operation: logical.DeleteOperation,
		Path:      "cleanup/" + name,
		Storage:   m.storage,
		EntityID:  "example-operator",
		ID:        "example-request",
	}); err != nil {
		t.Fatalf("dismiss overdue cleanup: %v", err)
	}

	m.wantRecords(2)
	m.wantMetric("openbao_grafana_cleanup_overdue 1")
	if left := m.overdue(); len(left) != 1 || left[other] == nil {
		t.Fatalf("dismissed the wrong cleanup: %v", left)
	}

	logged := false
	for line := range strings.Lines(m.logs.String()) {
		if strings.Contains(line, "dismissed overdue cleanup") && strings.Contains(line, "name="+name) &&
			strings.Contains(line, "entity_id=example-operator") && strings.Contains(line, "request_id=example-request") {
			logged = true
		}
	}

	if !logged {
		t.Error("dismissal was not logged with the cleanup name and OpenBao caller")
	}

	m.do(logical.DeleteOperation, "cleanup/"+other, nil)
	m.wantRecords(0)
	m.wantMetric("openbao_grafana_cleanup_overdue 0")
	if m.fake.callCount() != calls {
		t.Error("dismissal called Grafana")
	}
}

func TestCleanupDismissRefusesFuture(t *testing.T) {
	m := newMount(t).grafana()
	m.write("role/r", map[string]any{"basic_role": "Viewer"})
	lease := m.issue("r")
	name := lease.Data["token_name"].(string)

	_, err := m.try(logical.DeleteOperation, "cleanup/"+name, nil)

	var coded logical.HTTPCodedError
	if !errors.As(err, &coded) || coded.Code() != http.StatusNotFound {
		t.Fatalf("dismiss future cleanup: got %v, want a 404", err)
	}

	m.wantRecords(1)
	if _, err := m.revoke(lease); err != nil {
		t.Fatal(err)
	}

	m.wantNames("")
	m.wantRecords(0)
}

func TestRetryDeletesTheOldParent(t *testing.T) {
	m, where := rotatable(t, modeGrafana)
	m.fake.status["DELETE token"] = http.StatusForbidden
	m.write("config/rotate-root", nil)

	data := m.retry("0 0 0")
	if data["retiring_token_name"] != "old" || data["errors"].(map[string]string)["old"] == "" {
		t.Errorf("got %v", data)
	}

	clear(m.fake.status)

	if data := m.retry("0 0 0"); data["retiring_token_name"] != nil {
		t.Errorf("got %v", data)
	}

	m.wantOneParent(where)
}

func TestOneRunAtATime(t *testing.T) {
	m := newMount(t).grafana()
	m.write("role/r", map[string]any{"basic_role": "Viewer"})
	m.issue("r")
	late := m.issue("r")
	m.clock = m.clock.Add(2 * time.Hour)

	started, release := make(chan struct{}), make(chan struct{})

	var once sync.Once

	m.fake.set(func() {
		m.fake.before = func() {
			once.Do(func() {
				close(started)
				<-release
			})
		}
	})

	done := make(chan error)

	go func() {
		_, err := m.try(logical.UpdateOperation, "cleanup/retry", nil)
		done <- err
	}()

	<-started

	_, err := m.try(logical.UpdateOperation, "cleanup/retry", nil)

	var coded logical.HTTPCodedError
	if !errors.As(err, &coded) || coded.Code() != http.StatusConflict {
		t.Errorf("got %v, want a 409", err)
	}

	m.periodic()

	// A failure during the run is not lost with the names it had at its start.
	m.b.attempts.failed("obao-new", errors.New("just now"), m.clock)

	close(release)

	if err := <-done; err != nil {
		t.Fatal(err)
	}

	if m.b.attempts.get("obao-new").message != "just now" {
		t.Error("the run forgot a failure that it did not see")
	}

	if _, err := m.revoke(late); err != nil {
		t.Fatal(err)
	}

	m.wantRecords(0)
}

func TestRetryReturnsErrReadOnlyAsItIs(t *testing.T) {
	m, _ := rotatable(t, modeGrafana)
	m.fake.status["DELETE token"] = http.StatusForbidden
	m.write("config/rotate-root", nil)
	clear(m.fake.status)

	m.storage.refusePut = func(string) error { return logical.ErrReadOnly }

	if _, err := m.try(logical.UpdateOperation, "cleanup/retry", nil); err == nil || err.Error() != logical.ErrReadOnly.Error() {
		t.Errorf("got %v, want ErrReadOnly so that OpenBao forwards the request", err)
	}
}
