package grafanasecrets

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func rotatable(t *testing.T, mode string) (*mount, string) {
	t.Helper()

	m := newMount(t)
	where := ""
	data := map[string]any{"url": m.fake.URL, "token": "old-value", "parent_identity": "broker", "parent_token_name": "old"}

	if mode == modeCloud {
		where = place
		data["mode"], data["region"] = "cloud", "example-region"
	}

	m.fake.seed(where, "broker", &fakeToken{ID: "1", Name: "old", Value: "old-value"}, &fakeToken{ID: "2", Name: "bystander", Value: "x"})
	m.write("config", data)

	return m, where
}

func (m *mount) config() *config {
	m.Helper()

	cfg, err := getConfig(m.Context(), m.storage)
	if err != nil {
		m.Fatal(err)
	}

	return cfg
}

// wantOneParent checks that the only parent token left is the one in the config.
func (m *mount) wantOneParent(where string) {
	m.Helper()

	cfg := m.config()

	got := m.fake.names(where)
	slices.Sort(got)

	want := []string{"broker", "broker/bystander", "broker/" + cfg.ParentTokenName}
	slices.Sort(want)

	if !slices.Equal(got, want) || cfg.Retiring != nil {
		m.Fatalf("got %v, want %v; retiring %v", got, want, cfg.Retiring)
	}

	m.wantRecords(0)

	if _, err := m.b.verify(m.Context(), cfg); err != nil {
		m.Fatalf("the stored parent does not work: %v", err)
	}
}

func TestRotate(t *testing.T) {
	for _, mode := range []string{modeGrafana, modeCloud} {
		t.Run(mode, func(t *testing.T) {
			m, where := rotatable(t, mode)

			resp := m.write("config/rotate-root", nil)
			if name := resp.Data["parent_token_name"].(string); !strings.HasPrefix(name, "obao-parent-") || len(resp.Warnings) != 0 {
				t.Errorf("response: %v %v", resp.Data, resp.Warnings)
			}

			m.wantOneParent(where)

			for _, token := range m.fake.places[where][0].Tokens {
				if !token.Expires.IsZero() {
					t.Error("the new parent has an expiry")
				}
			}

			m.write("config/rotate-root", nil)
			m.wantOneParent(where)
		})
	}
}

func TestRotateRefuses(t *testing.T) {
	m := newMount(t)
	m.refuse("config/rotate-root", nil, "no config yet")
	m.grafana()
	m.refuse("config/rotate-root", nil, "needs parent_identity")

	m, _ = rotatable(t, modeGrafana)
	m.write("config", map[string]any{"parent_token_name": "typo", "verify_connection": false})
	m.refuse("config/rotate-root", nil, "no token named")
	m.write("config", map[string]any{"parent_identity": "typo", "verify_connection": false})
	m.refuse("config/rotate-root", nil, "nothing named")
}

// Each case stops a rotation somewhere, lets the periodic task run, and expects
// exactly one working parent.
func TestRotateStopped(t *testing.T) {
	broken := errors.New("storage broke")

	for name, stop := range map[string]func(m *mount){
		"create refused":  func(m *mount) { m.fake.status["POST token"] = http.StatusForbidden },
		"create finishes": func(m *mount) { m.fake.late["token"] = true },
		"config not stored": func(m *mount) {
			m.storage.refusePut = func(key string) error {
				if key == configKey {
					return broken
				}

				return nil
			}
		},
		"old token not deleted": func(m *mount) { m.fake.status["DELETE token"] = http.StatusBadGateway },
		"retiring not cleared": func(m *mount) {
			writes := 0
			m.storage.refusePut = func(key string) error {
				if key == configKey {
					writes++
				}

				if writes == 2 {
					return broken
				}

				return nil
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			m, where := rotatable(t, modeGrafana)
			stop(m)

			_, err := m.try(logical.UpdateOperation, "config/rotate-root", nil)
			m.fake.finishLate()

			if m.config().Retiring == nil && err == nil {
				t.Error("no error, and nothing left to do")
			}

			clear(m.fake.status)
			m.storage.refusePut = nil
			m.clock = m.clock.Add(11 * time.Minute)
			m.periodic()
			m.wantOneParent(where)
		})
	}
}

func TestStoredParentIsNeverCleanedUp(t *testing.T) {
	m, where := rotatable(t, modeGrafana)

	rec := &cleanupRecord{Name: "old", URL: m.fake.URL, IdentityID: "101", target: target{Type: typeServiceAccount}}
	if err := putJSON(t.Context(), m.storage, rec.key(), rec); err != nil {
		t.Fatal(err)
	}

	m.periodic()
	m.wantOneParent(where)
}

func (m *mount) metrics() string {
	m.Helper()

	return string(m.do(logical.ReadOperation, "metrics", nil).Data[logical.HTTPRawBody].([]byte))
}

func (m *mount) wantMetric(want string) {
	m.Helper()

	if body := m.metrics(); !strings.Contains(body, want+"\n") {
		m.Errorf("metrics lack %q:\n%s", want, body)
	}
}

// after moves the clock and lets the periodic task run.
func (m *mount) after(d time.Duration) {
	m.Helper()

	m.clock = m.clock.Add(d)
	m.periodic()
}

func (m *mount) wantParent(name string) {
	m.Helper()

	got := m.config().ParentTokenName
	if name == "" && strings.HasPrefix(got, "obao-parent-") || name == got {
		return
	}

	m.Fatalf("the parent is %q, want %q (empty means a new one)", got, name)
}

func TestNamesAreCheckedOnWrite(t *testing.T) {
	m, _ := rotatable(t, modeGrafana)
	m.refuse("config", map[string]any{"parent_token_name": "typo"}, "no token named")
	m.refuse("config", map[string]any{"parent_identity": "typo"}, "nothing named")

	m.fake.seed("", "other", &fakeToken{ID: "9", Name: "dead", Expires: m.clock.Add(-time.Hour)})
	m.refuse("config", map[string]any{"parent_identity": "other", "parent_token_name": "dead"}, "has expired")

	// Grafana cannot say, so the write goes ahead.
	m.fake.status["GET token"] = http.StatusBadGateway
	resp := m.write("config", map[string]any{"parent_token_name": "bystander"})

	if !strings.Contains(strings.Join(resp.Warnings, "\n"), "were not checked") {
		t.Errorf("warnings: %v", resp.Warnings)
	}
}

func TestParentTTL(t *testing.T) {
	for _, mode := range []string{modeGrafana, modeCloud} {
		t.Run(mode, func(t *testing.T) {
			m, where := rotatable(t, mode)

			resp := m.write("config", map[string]any{"parent_ttl": "48h"})
			if !strings.Contains(strings.Join(resp.Warnings, "\n"), "nothing replaces it") {
				t.Errorf("warnings: %v", resp.Warnings)
			}

			m.write("config/rotate-root", nil)
			m.wantOneParent(where)

			expires := m.clock.Add(48 * time.Hour)
			for _, token := range m.fake.places[where][0].Tokens {
				if token.Name != "bystander" && !token.Expires.Equal(expires) {
					t.Errorf("%s expires %v, want %v", token.Name, token.Expires, expires)
				}
			}

			if got := m.do(logical.ReadOperation, "config", nil).Data["parent_expires_at"]; got != "2026-01-03T12:00:00Z" {
				t.Errorf("parent_expires_at: %v", got)
			}
		})
	}
}

func TestScheduledRotation(t *testing.T) {
	for _, mode := range []string{modeGrafana, modeCloud} {
		t.Run(mode, func(t *testing.T) {
			m, where := rotatable(t, mode)

			resp := m.write("config", map[string]any{"rotation_period": "24h", "parent_ttl": "72h"})
			if !strings.Contains(strings.Join(resp.Warnings, "\n"), "the token old of broker will be replaced and deleted at 2026-01-02T12:00:00Z") {
				t.Errorf("warnings: %v", resp.Warnings)
			}

			m.after(23 * time.Hour)
			m.wantParent("old")
			m.wantMetric("openbao_grafana_parent_rotation_due_timestamp_seconds 1.7673552e+09")

			// Slow enough to eat into the grace period, if it were counted from
			// the start.
			m.fake.slow = func() { m.clock = m.clock.Add(30 * time.Second) }
			m.after(time.Hour)
			m.fake.slow = nil

			m.wantParent("")
			m.wantMetric(`openbao_grafana_rotate_total{outcome="success"} 1`)

			if m.config().Retiring == nil {
				t.Fatal("the old token has no grace period")
			}

			m.after(119 * time.Second)

			if names := m.fake.names(where); !slices.Contains(names, "broker/old") {
				t.Fatalf("the old token was deleted early: %v", names)
			}

			m.after(time.Second)
			m.wantOneParent(where)

			// And again, one period after the first.
			first := m.config().ParentTokenName
			m.after(25 * time.Hour)
			m.after(rotationGrace)
			m.wantOneParent(where)

			if m.config().ParentTokenName == first {
				t.Error("no second rotation")
			}
		})
	}
}

func TestParentRetirementStatus(t *testing.T) {
	m, where := rotatable(t, modeGrafana)
	m.write("config", map[string]any{"rotation_period": "24h"})
	m.after(24 * time.Hour)
	m.fake.status["DELETE token"] = http.StatusForbidden
	m.after(time.Minute)
	m.wantMetric("openbao_grafana_parent_retirement_overdue 0")

	if got := m.overdue()["old"]["retiring_parent"]; got != true {
		t.Errorf("retiring parent during grace: %v", got)
	}

	m.after(2 * time.Minute)
	m.wantMetric("openbao_grafana_parent_retirement_overdue 1")
	m.wantMetric("openbao_grafana_cleanup_overdue 0")

	if got := m.overdue()["old"]["retiring_parent"]; got != true {
		t.Errorf("retiring parent after grace: %v", got)
	}

	if got := m.do(logical.ReadOperation, "config/check", nil).Data["retiring_token_name"]; got != "old" {
		t.Errorf("retiring_token_name: %v", got)
	}

	clear(m.fake.status)
	m.retry("0 0 0")
	m.wantOneParent(where)
	m.wantMetric("openbao_grafana_parent_retirement_overdue 0")

	if found := m.overdue(); len(found) != 0 {
		t.Errorf("after retry: %v", found)
	}
}

func TestParentRetirementWriteWarning(t *testing.T) {
	m, _ := rotatable(t, modeGrafana)
	m.fake.status["DELETE token"] = http.StatusForbidden
	m.write("config/rotate-root", nil)
	m.periodic()
	m.wantMetric("openbao_grafana_parent_retirement_overdue 1")

	resp := m.write("config", map[string]any{"token": "old-value"})
	warnings := strings.Join(resp.Warnings, "\n")
	if !strings.Contains(warnings, "old") || !strings.Contains(warnings, "parent_token_name") || strings.Contains(warnings, "old-value") {
		t.Error("expected a warning naming the pending token and parent_token_name, without the token value")
	}

	if m.config().Retiring == nil {
		t.Error("expected a pending retirement")
	}
}

func TestRotateRootDuringTheGracePeriod(t *testing.T) {
	m, where := rotatable(t, modeGrafana)
	m.write("config", map[string]any{"rotation_period": "24h"})
	m.after(24 * time.Hour)

	if m.config().Retiring == nil {
		t.Fatal("nothing is retiring")
	}

	m.refuse("config", map[string]any{"parent_token_name": "old"}, "rotation has replaced")

	m.fake.status["DELETE token"] = http.StatusBadGateway
	if _, err := m.try(logical.UpdateOperation, "config/rotate-root", nil); err == nil || !strings.Contains(err.Error(), "could not be deleted") {
		t.Errorf("got %v", err)
	}

	clear(m.fake.status)
	m.write("config/rotate-root", nil)
	m.wantOneParent(where)
}

func TestRotateRootReturnsErrReadOnlyAsItIs(t *testing.T) {
	m, _ := rotatable(t, modeGrafana)
	m.write("config", map[string]any{"rotation_period": "24h"})
	m.after(24 * time.Hour)

	if m.config().Retiring == nil {
		t.Fatal("nothing is retiring")
	}

	m.storage.refusePut = func(string) error { return logical.ErrReadOnly }

	if _, err := m.try(logical.UpdateOperation, "config/rotate-root", nil); err == nil || err.Error() != logical.ErrReadOnly.Error() {
		t.Errorf("got %v, want ErrReadOnly so that OpenBao forwards the request", err)
	}
}

// A rotation that stopped just after it changed the config leaves a record. If
// the next rotation runs before that record does, the token still gets its
// grace period.
func TestLeftoverRecordKeepsTheGracePeriod(t *testing.T) {
	for _, mode := range []string{modeGrafana, modeCloud} {
		t.Run(mode, func(t *testing.T) {
			m, where := rotatable(t, mode)
			m.write("config", map[string]any{"rotation_period": "24h"})

			cfg := m.config()

			c, err := m.b.newClient(cfg)
			if err != nil {
				t.Fatal(err)
			}

			identityID, _, err := c.findParent(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}

			rec := &cleanupRecord{Name: "old", Due: m.clock.Unix(), URL: cfg.URL, IdentityID: identityID, target: cfg.parentTarget()}
			if err := putJSON(t.Context(), m.storage, rec.key(), rec); err != nil {
				t.Fatal(err)
			}

			m.after(24 * time.Hour)
			m.wantParent("")

			if names := m.fake.names(where); !slices.Contains(names, "broker/old") {
				t.Fatalf("the old token was deleted early: %v", names)
			}

			m.wantRecords(0)
			m.after(rotationGrace)
			m.wantOneParent(where)
		})
	}
}

func TestScheduledRotationFails(t *testing.T) {
	m, where := rotatable(t, modeGrafana)
	m.write("config", map[string]any{"rotation_period": "24h"})
	m.fake.status["POST token"] = http.StatusForbidden

	m.after(24 * time.Hour)
	m.wantParent("old")
	m.wantMetric(`openbao_grafana_rotate_total{outcome="error"} 1`)

	if !strings.Contains(m.logs.String(), "could not rotate the parent token") {
		t.Error("nothing in the log")
	}

	clear(m.fake.status)
	m.after(9 * time.Minute)
	m.wantParent("old")
	m.after(time.Minute)
	m.wantParent("")
	m.after(rotationGrace)
	m.wantOneParent(where)

	// A config write ends the wait.
	m, _ = rotatable(t, modeGrafana)
	m.write("config", map[string]any{"rotation_period": "24h"})
	m.fake.status["POST token"] = http.StatusForbidden
	m.after(24 * time.Hour)
	clear(m.fake.status)
	m.write("config", map[string]any{"rotation_period": "23h"})
	m.periodic()
	m.wantParent("")
}

func TestRotationClock(t *testing.T) {
	m, _ := rotatable(t, modeGrafana)

	// An old parent gets a whole period after the schedule is turned on.
	m.after(1000 * time.Hour)
	m.write("config", map[string]any{"rotation_period": "24h"})
	m.after(23 * time.Hour)
	m.wantParent("old")

	// The same values again change nothing.
	resp := m.write("config", map[string]any{"rotation_period": "24h", "parent_identity": "broker", "parent_token_name": "old"})
	if len(resp.Warnings) != 1 { // plain http
		t.Errorf("warnings: %v", resp.Warnings)
	}

	m.after(time.Hour)
	m.wantParent("")
}

func TestExpiryBringsRotationForward(t *testing.T) {
	m := newMount(t)
	m.fake.seed("", "broker", &fakeToken{ID: "1", Name: "old", Value: "old-value", Expires: m.clock.Add(10 * time.Hour)})

	data := map[string]any{
		"url": m.fake.URL, "token": "old-value", "parent_identity": "broker", "parent_token_name": "old",
		"rotation_period": "720h", "verify_connection": false,
	}
	m.write("config", data)

	// The engine has not looked yet, and cannot at first.
	m.fake.status["GET token"] = http.StatusBadGateway
	m.periodic()

	if m.config().ExpiryChecked || !strings.Contains(m.logs.String(), "could not look up the parent token") {
		t.Error("a failed lookup was taken as done, or not logged")
	}

	clear(m.fake.status)
	m.periodic()
	m.wantMetric("openbao_grafana_parent_expiry_timestamp_seconds 1.7673048e+09")

	m.after(4 * time.Hour)
	m.wantParent("old")
	m.after(time.Hour)
	m.wantParent("")

	// The new parent has no expiry, so there is none to show.
	if strings.Contains(m.metrics(), "parent_expiry_timestamp_seconds 1") {
		t.Error("the expiry of the old parent is still shown")
	}
}

func TestTurningTheScheduleOff(t *testing.T) {
	m, _ := rotatable(t, modeGrafana)
	m.write("config", map[string]any{"rotation_period": "24h", "parent_ttl": "72h"})
	m.write("config/rotate-root", nil)

	resp := m.write("config", map[string]any{"rotation_period": 0})
	if !strings.Contains(strings.Join(resp.Warnings, "\n"), "expires at 2026-01-04T12:00:00Z and nothing replaces it") {
		t.Errorf("warnings: %v", resp.Warnings)
	}

	name := m.config().ParentTokenName
	m.after(71 * time.Hour)
	m.wantParent(name)

	if strings.Contains(m.metrics(), "rotation_due_timestamp_seconds 1") {
		t.Error("a rotation is still shown as due")
	}

	m.do(logical.DeleteOperation, "config", nil)
	m.periodic()
}
