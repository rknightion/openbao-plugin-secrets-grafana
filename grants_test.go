package grafanasecrets

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// granting returns a mount with a role r that uses an RBAC role and a team, and
// the place where its accounts are.
func granting(t *testing.T, mode string) (*mount, string) {
	t.Helper()

	m := newMount(t)
	m.fake.teams = []*fakeTeam{{Name: "other"}, {Name: "CI"}}
	m.fake.rbac = map[string][]string{"fixed:reports:reader": nil, "custom:ci": nil}
	role := map[string]any{"basic_role": "None", "rbac_roles": "custom:ci", "teams": "CI", "ttl": "15m"}

	if mode == modeGrafana {
		m.grafana()
		m.write("role/r", role)

		return m, ""
	}

	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.fake.stack.Certificate().Raw})
	m.cloud()
	m.write("config", map[string]any{"ca_cert": string(cert)})

	role["stack"] = "example"
	m.write("role/r", role)

	return m, "example"
}

// helpers counts the helper accounts that exist.
func (f *fakeGrafana) helpers() int {
	count := 0

	for _, identity := range f.places["example"] {
		if strings.HasPrefix(identity.Name, helperPrefix) {
			count++
		}
	}

	return count
}

func TestRBACRolesAndTeams(t *testing.T) {
	for _, mode := range []string{modeGrafana, modeCloud} {
		t.Run(mode, func(t *testing.T) {
			m, where := granting(t, mode)

			// When the lease's token is made, the account has everything and the
			// helper is gone.
			checked := false
			m.fake.slow = func() {
				accounts := m.fake.places[where]

				newest := accounts[len(accounts)-1]
				if strings.HasPrefix(newest.Name, helperPrefix) {
					if newest.Body["role"] != "Admin" {
						t.Errorf("helper: %v", newest.Body)
					}

					return
				}

				checked = true

				if !slices.Contains(m.fake.teams[1].Members, newest.ID) || !slices.Contains(m.fake.rbac["custom:ci"], newest.ID) || m.fake.helpers() != 0 {
					t.Errorf("teams %v, roles %v, %d helpers", m.fake.teams[1].Members, m.fake.rbac, m.fake.helpers())
				}
			}

			lease := m.issue("r")
			name := lease.Data["token_name"].(string)

			if !checked {
				t.Error("no token was made")
			}

			m.wantNames(where, name, name+"/"+name)
			m.wantRecords(1)

			if len(m.fake.teams[0].Members)+len(m.fake.rbac["fixed:reports:reader"]) != 0 {
				t.Error("granted something else")
			}

			if _, err := m.revoke(lease); err != nil {
				t.Fatal(err)
			}

			m.wantNames(where)
			m.wantRecords(0)
		})
	}
}

func TestGrantsThatDoNotExist(t *testing.T) {
	for _, mode := range []string{modeGrafana, modeCloud} {
		for name, tc := range map[string]struct {
			change func(m *mount)
			want   string
		}{
			"no such role": {func(m *mount) { delete(m.fake.rbac, "custom:ci") }, `rbac_roles: "custom:ci" does not exist`},
			"no such team": {func(m *mount) { m.fake.teams = nil }, `teams: "CI" does not exist`},
			"other case":   {func(m *mount) { m.fake.teams[1].Name = "ci" }, `teams: "CI" does not exist`},
			"no RBAC":      {func(m *mount) { m.fake.rbac = nil }, "this Grafana has no RBAC roles"},
		} {
			t.Run(mode+" "+name, func(t *testing.T) {
				m, where := granting(t, mode)
				tc.change(m)

				_, err := m.try(logical.ReadOperation, "creds/r", nil)
				if !isBadRequest(err) || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("got %v, want a 400 with %q", err, tc.want)
				}

				m.wantNames(where)
				m.wantRecords(0)
			})
		}
	}
}

func TestGrantsThatFail(t *testing.T) {
	for _, mode := range []string{modeGrafana, modeCloud} {
		for _, step := range []string{"GET rbac", "GET team", "PUT rbac", "POST team", "POST identity", "POST token"} {
			t.Run(mode+" "+step, func(t *testing.T) {
				m, where := granting(t, mode)
				m.fake.status[step] = http.StatusForbidden

				if _, err := m.try(logical.ReadOperation, "creds/r", nil); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
					t.Errorf("got %v", err)
				}

				m.wantNames(where)
				m.wantRecords(0)
			})
		}

		t.Run(mode+" cancelled wait", func(t *testing.T) {
			m, where := granting(t, mode)
			m.b.teamWait = time.Hour

			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()

			_, err := m.b.HandleRequest(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "creds/r", Storage: m.storage})
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("got %v", err)
			}

			m.wantNames(where)
		})
	}
}

func TestTheStackIsNotUsable(t *testing.T) {
	m, where := granting(t, modeCloud)
	m.fake.stackURL = m.fake.URL

	if _, err := m.try(logical.ReadOperation, "creds/r", nil); err == nil || !strings.Contains(err.Error(), "not https") {
		t.Errorf("got %v", err)
	}

	m.write("role/r", map[string]any{"basic_role": "None", "teams": "CI", "stack": "unknown"})

	if _, err := m.try(logical.ReadOperation, "creds/r", nil); !isBadRequest(err) || !strings.Contains(err.Error(), `no stack "unknown"`) {
		t.Errorf("got %v", err)
	}

	m.wantNames(where)
	m.wantRecords(0)
}

func TestHelperThatCannotBeDeleted(t *testing.T) {
	m, where := granting(t, modeCloud)
	m.fake.status["DELETE identity"] = http.StatusBadGateway

	name := m.issue("r").Data["token_name"].(string)

	if found := m.overdue(); len(found) != 1 {
		t.Errorf("waiting cleanups: %v", found)
	}

	clear(m.fake.status)
	m.periodic()
	m.wantNames(where, name, name+"/"+name)
	m.wantRecords(1)
}

func TestHelperThatIsCreatedLate(t *testing.T) {
	m, where := granting(t, modeCloud)
	m.fake.late["identity"] = true

	if _, err := m.try(logical.ReadOperation, "creds/r", nil); err == nil {
		t.Fatal("no error")
	}

	m.fake.finishLate()

	if m.fake.helpers() != 1 {
		t.Fatal("the test made no helper")
	}

	m.after(helperLife)
	m.wantNames(where)
	m.wantRecords(0)
}
