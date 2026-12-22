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
				if token.Lifetime != 0 || token.ExpiresAt != "" {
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
	m.refuse("config/rotate-root", nil, "set parent_identity")

	m, _ = rotatable(t, modeGrafana)
	m.write("config", map[string]any{"parent_token_name": "typo"})
	m.refuse("config/rotate-root", nil, "no token named")
	m.write("config", map[string]any{"parent_identity": "typo"})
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

			if m.config().Retiring != nil {
				m.refuse("config/rotate-root", nil, "has not deleted old yet")
			} else if err == nil {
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
