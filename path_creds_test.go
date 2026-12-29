package grafanasecrets

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func TestIssueAndRevoke(t *testing.T) {
	for name, tc := range map[string]struct {
		cloud    bool
		place    string
		existing string
		role     map[string]any
	}{
		"attached account":          {false, "", "ci", map[string]any{"service_account": "ci"}},
		"created account":           {false, "", "", map[string]any{"basic_role": "Editor"}},
		"attached account on stack": {true, "example", "ci", map[string]any{"service_account": "ci", "stack": "example"}},
		"created account on stack":  {true, "example", "", map[string]any{"basic_role": "Editor", "stack": "example"}},
		"attached policy":           {true, place, "writer", map[string]any{"credential_type": "access_policy_token", "access_policy": "writer"}},
		"created policy": {true, place, "", map[string]any{
			"credential_type": "access_policy_token", "scopes": "metrics:write", "realms": stackRealm, "allowed_subnets": "192.0.2.0/24",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMount(t)
			if tc.cloud {
				m.cloud()
			} else {
				m.grafana()
			}

			// Names that only resemble the right one, over two pages.
			m.fake.pageSize = 2
			before := []string{"ci-other", "writer-other", "zz-ci", "zz-writer"}

			for _, near := range before {
				m.fake.seed(tc.place, near)
			}

			if tc.existing != "" {
				m.fake.seed(tc.place, tc.existing)
				before = append(before, tc.existing)
			}

			tc.role["ttl"], tc.role["max_ttl"] = "15m", "1h"
			m.write("role/My.Role", tc.role)

			lease := m.issue("My.Role")
			if lease.Secret.TTL != 15*time.Minute || lease.Secret.MaxTTL != time.Hour {
				t.Errorf("lease: %v, %v", lease.Secret.TTL, lease.Secret.MaxTTL)
			}

			name := lease.Data["token_name"].(string)
			if !strings.HasPrefix(name, "obao-my-role-") {
				t.Errorf("name: %s", name)
			}

			owner := tc.existing
			if owner == "" {
				owner = name
			}

			if !slices.Contains(m.fake.names(tc.place), owner+"/"+name) {
				t.Fatalf("no token on %s: %v", owner, m.fake.names(tc.place))
			}

			m.wantExpiry(tc.place, owner)
			m.wantRecords(1)

			if _, err := m.revoke(lease); err != nil {
				t.Fatal(err)
			}

			m.wantNames(tc.place, before...)
			m.wantRecords(0)
		})
	}
}

func TestCredsStackSelection(t *testing.T) {
	m := newMount(t).cloud()
	m.write("role/ci", map[string]any{"basic_role": "Viewer", "allowed_stacks": "example-two,example"})
	before := m.fake.callCount()
	for _, tc := range []struct {
		data map[string]any
		want string
	}{
		{nil, "stack is required; choose one of the role's allowed_stacks: example, example-two"},
		{map[string]any{"stack": "other"}, "stack must be in the role's allowed_stacks: example, example-two"},
	} {
		if _, err := m.try(logical.ReadOperation, "creds/ci", tc.data); !isBadRequest(err) || err.Error() != tc.want {
			t.Errorf("request %v: got %v, want 400: %s", tc.data, err, tc.want)
		}
	}
	if m.fake.callCount() != before {
		t.Fatal("refused requests reached Grafana")
	}
	m.wantRecords(0)

	lease := m.do(logical.ReadOperation, "creds/ci", map[string]any{"stack": "example"})
	name := lease.Data["token_name"].(string)
	m.wantNames("example", name, name+"/"+name)
	rec, err := getRecord(t.Context(), m.storage, lease.Secret.InternalData["cleanup_key"].(string))
	if err != nil || rec == nil || rec.Stack != "example" || lease.Data["stack"] != "example" {
		t.Fatalf("stack %v, record %v, error %v", lease.Data["stack"], rec, err)
	}

	m.write("role/ci", map[string]any{"basic_role": "Viewer", "stack": "example-two", "allowed_stacks": "example,example-two"})
	if _, err := m.revoke(lease); err != nil {
		t.Fatal(err)
	}
	m.wantNames("example")
	if got := m.issue("ci").Data["stack"]; got != "example-two" {
		t.Fatalf("default stack: %v", got)
	}
}

func TestCredsStackRestrictions(t *testing.T) {
	m := newMount(t).cloud()
	m.refuse("role/ci", map[string]any{"basic_role": "Viewer", "allowed_stacks": "example,../other"}, "slug")
	m.refuse("role/ci", map[string]any{"basic_role": "Viewer", "stack": "other", "allowed_stacks": "example"}, "allowed_stacks")
	m.refuse("role/ci", map[string]any{"credential_type": "access_policy_token", "access_policy": "ci", "allowed_stacks": "example"}, "allowed_stacks")
	newMount(t).grafana().refuse("role/ci", map[string]any{"basic_role": "Viewer", "allowed_stacks": "example"}, "cloud")

	m.write("role/ci", map[string]any{"basic_role": "Viewer", "stack": "example"})
	before := m.fake.callCount()
	for _, stack := range []string{"example", "other"} {
		const want = "this role does not accept a stack parameter"
		if _, err := m.try(logical.ReadOperation, "creds/ci", map[string]any{"stack": stack}); !isBadRequest(err) || err.Error() != want {
			t.Errorf("fixed role with stack %q: got %v, want 400: %s", stack, err, want)
		}
	}
	if m.fake.callCount() != before {
		t.Fatal("refused requests reached Grafana")
	}
	m.wantRecords(0)
}

func TestCallerAttributedNames(t *testing.T) {
	m := newMount(t).cloud()
	roleName := strings.Repeat("r", 80)
	m.write("role/"+roleName, map[string]any{
		"credential_type": "access_policy_token", "scopes": "metrics:write", "realms": stackRealm,
	})
	m.fake.seed("example", "ci")
	m.write("role/attached", map[string]any{"service_account": "ci", "stack": "example"})

	issue := func(role, displayName, stem string) (*logical.Response, string) {
		t.Helper()
		lease, err := m.b.HandleRequest(t.Context(), &logical.Request{
			Operation: logical.ReadOperation, Path: "creds/" + role, DisplayName: displayName, Storage: m.storage,
		})
		if err != nil {
			t.Fatal(err)
		}

		name := lease.Data["token_name"].(string)
		if !regexp.MustCompile("^obao-"+stem+"-[a-z2-7]{12}$").MatchString(name) || len(name) > 82 {
			t.Fatalf("unexpected token name %q for stem %q", name, stem)
		}

		return lease, name
	}

	lease, _ := issue("attached", "Build/West", "attached")
	if _, err := m.revoke(lease); err != nil {
		t.Fatal(err)
	}

	m.write("config", map[string]any{"include_caller_in_name": true})
	if got := m.do(logical.ReadOperation, "config", nil).Data["include_caller_in_name"]; got != true {
		t.Fatalf("include_caller_in_name: got %v, want true", got)
	}

	lease, name := issue("attached", "Build/West", "attached-build-west")
	m.wantNames("example", "ci", "ci/"+name)
	if _, err := m.revoke(lease); err != nil {
		t.Fatal(err)
	}
	m.wantNames("example", "ci")
	m.wantRecords(0)

	_, name = issue(roleName, "Build/Éast_Node "+strings.Repeat("A", 64), strings.Repeat("r", 31)+"-build--ast_node-"+strings.Repeat("a", 16))
	m.wantNames(place, name, name+"/"+name)
	m.wantRecords(1)

	m.write("config", map[string]any{"include_caller_in_name": false})
	m.after(2 * time.Hour)
	m.wantNames(place)
	m.wantRecords(0)
	issue("attached", "Build/West", "attached")
}

// wantExpiry checks that the token ends one minute after its hour of max_ttl.
func (m *mount) wantExpiry(place, owner string) {
	m.Helper()

	for _, identity := range m.fake.places[place] {
		if identity.Name != owner {
			continue
		}

		token := identity.Tokens[0]
		if !token.Expires.Equal(m.clock.Add(61 * time.Minute)) {
			m.Errorf("expiry: %v", token.Expires)
		}
	}
}

func TestCreatedPolicyHoldsTheRole(t *testing.T) {
	m := newMount(t).cloud()
	m.write("role/r", map[string]any{
		"credential_type": "access_policy_token", "scopes": "metrics:write,logs:write",
		"realms":          []any{map[string]any{"type": "stack", "identifier": "123456", "labelPolicies": []any{map[string]any{"selector": `{env="dev"}`}}}},
		"allowed_subnets": "192.0.2.0/24",
	})
	m.issue("r")

	body := m.fake.places[place][0].Body
	realm := body["realms"].([]any)[0].(map[string]any)
	subnets := body["conditions"].(map[string]any)["allowedSubnets"].([]any)

	if len(body["scopes"].([]any)) != 2 || realm["identifier"] != "123456" || len(realm["labelPolicies"].([]any)) != 1 || subnets[0] != "192.0.2.0/24" {
		t.Errorf("policy: %v", body)
	}
}

func TestMountLimitCapsTheToken(t *testing.T) {
	m := newMount(t).grafana()
	m.write("role/r", map[string]any{"basic_role": "Viewer", "ttl": "200h", "max_ttl": "300h"})

	lease := m.issue("r")
	if lease.Secret.TTL != 100*time.Hour || lease.Secret.MaxTTL != 100*time.Hour {
		t.Errorf("lease: %v, %v", lease.Secret.TTL, lease.Secret.MaxTTL)
	}

	if got := m.fake.places[""][0].Tokens[0].Expires.Sub(m.clock); got != 100*time.Hour+time.Minute {
		t.Errorf("lifetime: %v", got)
	}
}

func TestRenewUsesTheIssuedTimes(t *testing.T) {
	m := newMount(t).grafana()
	m.write("role/r", map[string]any{"basic_role": "Viewer", "ttl": "15m", "max_ttl": "1h"})
	lease := m.issue("r")
	m.write("role/r", map[string]any{"basic_role": "Viewer", "ttl": "50h"})
	calls := m.fake.callCount()

	resp, err := m.b.HandleRequest(t.Context(), &logical.Request{Operation: logical.RenewOperation, Secret: lease.Secret, Storage: m.storage})
	if err != nil {
		t.Fatal(err)
	}

	if resp.Secret.TTL != 15*time.Minute || resp.Secret.MaxTTL != time.Hour || m.fake.callCount() != calls {
		t.Errorf("renewed: %v, %v", resp.Secret.TTL, resp.Secret.MaxTTL)
	}
}

func TestNoRecordNoCreate(t *testing.T) {
	m := newMount(t).grafana()
	m.write("role/r", map[string]any{"basic_role": "Viewer"})
	calls := m.fake.callCount()
	m.storage.refusePut = func(string) error { return logical.ErrReadOnly }

	if _, err := m.try(logical.ReadOperation, "creds/r", nil); !errors.Is(err, logical.ErrReadOnly) {
		t.Errorf("got %v, want ErrReadOnly so that OpenBao forwards the request", err)
	}

	if m.fake.callCount() != calls {
		t.Error("called Grafana without a record")
	}
}

func TestFailedIssue(t *testing.T) {
	for name, tc := range map[string]struct {
		operation   string
		status      int
		wantCode    int
		wantRecords int
		wantText    string
	}{
		"account refused":      {"POST identity", 403, 502, 0, "HTTP 403"},
		"token refused":        {"POST token", 400, 502, 0, "lower max_ttl"},
		"rate limited":         {"POST token", 429, 429, 0, "HTTP 429"},
		"token outcome unsure": {"POST token", 500, 502, 1, "HTTP 500"},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMount(t).grafana()
			m.write("role/r", map[string]any{"basic_role": "Viewer"})
			m.fake.status[tc.operation] = tc.status

			_, err := m.try(logical.ReadOperation, "creds/r", nil)

			var coded logical.HTTPCodedError
			if !errors.As(err, &coded) || coded.Code() != tc.wantCode {
				t.Errorf("got %v, want HTTP %d", err, tc.wantCode)
			}

			if !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("got %q, want it to mention %q", err, tc.wantText)
			}

			m.wantNames("")
			m.wantRecords(tc.wantRecords)
		})
	}
}

func TestCreateThatFinishesLate(t *testing.T) {
	m := newMount(t).grafana()
	m.write("role/r", map[string]any{"basic_role": "Viewer"})
	m.fake.late["identity"] = true

	if _, err := m.try(logical.ReadOperation, "creds/r", nil); err == nil {
		t.Fatal("no error")
	}

	m.fake.finishLate()

	if len(m.fake.names("")) != 1 {
		t.Fatal("the late account is not there")
	}

	m.periodic()
	m.wantRecords(1)

	m.clock = m.clock.Add(67 * time.Minute)
	m.periodic()
	m.wantNames("")
	m.wantRecords(0)
}

func TestFailureCleansUpAfterTheRequestEnded(t *testing.T) {
	m := newMount(t).grafana()
	m.write("role/r", map[string]any{"basic_role": "Viewer"})

	ctx, cancel := context.WithCancel(t.Context())
	m.fake.status["POST token"] = http.StatusForbidden
	m.storage.refusePut = func(string) error {
		time.AfterFunc(50*time.Millisecond, cancel)

		return nil
	}
	m.b.retryWait = time.Second
	m.fake.status["POST token"] = http.StatusBadRequest

	_, err := m.b.HandleRequest(ctx, &logical.Request{Operation: logical.ReadOperation, Path: "creds/r", Storage: m.storage})
	if err == nil {
		t.Fatal("no error")
	}

	m.wantNames("")
}

func TestNewAccountRace(t *testing.T) {
	m := newMount(t).grafana()
	m.write("role/r", map[string]any{"basic_role": "Viewer"})
	m.fake.fresh = 2
	m.issue("r")
}

func TestAttachFollowsTheName(t *testing.T) {
	m := newMount(t).grafana()
	m.write("role/r", map[string]any{"service_account": "ci"})

	if _, err := m.try(logical.ReadOperation, "creds/r", nil); err == nil || !strings.Contains(err.Error(), `named "ci"`) {
		t.Errorf("missing account: %v", err)
	}

	m.wantRecords(0)

	account := m.fake.seed("", "ci")
	renamed, rebuilt := m.issue("r"), m.issue("r")

	account.Name = "renamed"

	if _, err := m.revoke(renamed); err != nil {
		t.Fatal(err)
	}

	if len(account.Tokens) != 1 {
		t.Errorf("tokens after revoking on a renamed account: %d", len(account.Tokens))
	}

	// Another account now has the ID.
	account.Name = "somebody-else"
	account.Tokens = []*fakeToken{{ID: "1", Name: "theirs", Value: "x"}}

	if _, err := m.revoke(rebuilt); err != nil {
		t.Fatal(err)
	}

	m.wantNames("", "somebody-else", "somebody-else/theirs")
	m.wantRecords(0)
}

func TestDisabledIdentityIsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		mount func(*mount) *mount
		place string
		role  map[string]any
	}{
		"account": {(*mount).grafana, "", map[string]any{"service_account": "ci"}},
		"policy": {(*mount).cloud, "region/prod-eu-west-2", map[string]any{
			"credential_type": "access_policy_token", "access_policy": "ci", "region": "prod-eu-west-2",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			m := tc.mount(newMount(t))
			m.write("role/r", tc.role)
			identity := m.fake.seed(tc.place, "ci")
			lease := m.issue("r")

			m.fake.set(func() { identity.Disabled = true })

			if _, err := m.try(logical.ReadOperation, "creds/r", nil); err == nil || !strings.Contains(err.Error(), "disabled") {
				t.Errorf("got %v, want an error that says it is disabled", err)
			}

			// What was issued before can still be cleaned up.
			if _, err := m.revoke(lease); err != nil {
				t.Fatal(err)
			}

			m.wantNames(tc.place, "ci")
			m.wantRecords(0)
		})
	}
}

func TestRevokeWhenTheAccountIsGone(t *testing.T) {
	m := newMount(t).grafana()
	m.fake.seed("", "ci")
	m.write("role/r", map[string]any{"service_account": "ci"})
	lease := m.issue("r")
	m.fake.places[""] = nil

	// A 404 is not proof while the search does not work.
	m.fake.status["GET identity"] = http.StatusNotFound

	if _, err := m.revoke(lease); err == nil {
		t.Fatal("took a 404 from a broken search as proof")
	}

	delete(m.fake.status, "GET identity")

	if _, err := m.revoke(lease); err != nil {
		t.Fatal(err)
	}

	m.wantRecords(0)
}

func TestNothingLeaksTheToken(t *testing.T) {
	m := newMount(t).grafana()
	m.write("role/r", map[string]any{"basic_role": "Viewer"})
	lease := m.issue("r")
	value := lease.Data["token"].(string)

	m.fake.status["GET identity"] = http.StatusInternalServerError
	_, err := m.revoke(lease)
	m.periodic()

	for _, secret := range []string{value, parentValue} {
		if strings.Contains(m.logs.String(), secret) || strings.Contains(err.Error(), secret) {
			t.Error("a token reached a log or an error")
		}
	}
}

func TestShorterTTL(t *testing.T) {
	m := newMount(t).grafana()
	m.write("role/r", map[string]any{"basic_role": "Viewer", "ttl": "15m", "max_ttl": "1h"})

	for asked, want := range map[string]time.Duration{"5m": 5 * time.Minute, "1800": 30 * time.Minute, "1h": time.Hour} {
		lease := m.do(logical.ReadOperation, "creds/r", map[string]any{"ttl": asked})
		if lease.Secret.TTL != want || lease.Secret.MaxTTL != want {
			t.Errorf("ttl=%s: lease of %v, at most %v", asked, lease.Secret.TTL, lease.Secret.MaxTTL)
		}

		if got, want := lease.Data["expires_at"], m.clock.Add(want+expiryMargin).Format(time.RFC3339); got != want {
			t.Errorf("ttl=%s: expires_at %v, want %v", asked, got, want)
		}

		accounts := m.fake.places[""]
		if got := accounts[len(accounts)-1].Tokens[0].Expires; !got.Equal(m.clock.Add(want + expiryMargin)) {
			t.Errorf("ttl=%s: Grafana has %v", asked, got)
		}
	}

	for _, asked := range []string{"61m", "0", "-5m"} {
		resp, err := m.try(logical.ReadOperation, "creds/r", map[string]any{"ttl": asked})
		if err == nil && resp != nil {
			// The framework refuses a negative one itself.
			err = resp.Error()
		}

		if err == nil || !strings.Contains(err.Error(), "ttl") {
			t.Errorf("ttl=%s: got %v", asked, err)
		}
	}

	m.wantRecords(3)

	// The next request without it is not affected.
	if lease := m.issue("r"); lease.Secret.TTL != 15*time.Minute || lease.Secret.MaxTTL != time.Hour {
		t.Errorf("lease of %v, at most %v", lease.Secret.TTL, lease.Secret.MaxTTL)
	}
}

// While the parent is broken, every request fails. Grafana made nothing, so
// there is nothing to clean up, and nothing that should be reported as left.
func TestRefusedCreateLeavesNoCleanup(t *testing.T) {
	policy := map[string]any{"credential_type": "access_policy_token", "scopes": "metrics:write", "realms": orgRealm}
	account := map[string]any{"basic_role": "Viewer", "stack": "example"}

	for name, tc := range map[string]struct {
		role    map[string]any
		refused string
	}{
		"account":          {account, "POST identity"},
		"policy":           {policy, "POST identity"},
		"attached account": {map[string]any{"service_account": "ci", "stack": "example"}, "POST token"},
		"helper":           {map[string]any{"basic_role": "None", "stack": "example", "teams": "CI"}, "POST identity"},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMount(t).cloud()
			m.fake.seed("example", "ci")
			m.write("role/r", tc.role)
			m.fake.status[tc.refused] = http.StatusForbidden
			m.fake.status["DELETE identity"] = http.StatusForbidden
			m.fake.status["DELETE token"] = http.StatusForbidden

			// Only the request itself fails, so listing for a cleanup would too.
			m.fake.before = func() {
				m.fake.set(func() {
					if len(m.fake.calls) > 0 && strings.HasPrefix(m.fake.calls[len(m.fake.calls)-1], tc.refused) {
						m.fake.status["GET identity"] = http.StatusForbidden
						m.fake.status["GET token"] = http.StatusForbidden
					}
				})
			}

			if _, err := m.try(logical.ReadOperation, "creds/r", nil); err == nil {
				t.Fatal("no error")
			}

			m.wantRecords(0)

			if found := m.overdue(); len(found) != 0 {
				t.Errorf("waiting cleanups: %v", found)
			}
		})
	}

	m, _ := rotatable(t, modeGrafana)
	m.fake.status["POST token"] = http.StatusForbidden
	calls := m.fake.callCount()

	if _, err := m.try(logical.UpdateOperation, "config/rotate-root", nil); err == nil {
		t.Fatal("no error")
	}

	m.wantRecords(0)

	// Two to find the parent, and the one that was refused.
	if got := m.fake.callCount() - calls; got != 3 {
		t.Errorf("%d calls", got)
	}
}

func TestCredsUpdate(t *testing.T) {
	m := newMount(t).cloud()
	m.write("role/ci", map[string]any{"basic_role": "Viewer", "stack": "example-two", "allowed_stacks": "example,example-two"})
	m.refuse("creds/ci", map[string]any{"typo": "5m"}, "typo")
	if _, err := m.try(logical.UpdateOperation, "data/creds/ci", nil); !errors.Is(err, logical.ErrUnsupportedOperation) {
		t.Fatalf("KV write: got %v, want unsupported operation", err)
	}
	m.wantRecords(0)

	lease := m.write("creds/ci", map[string]any{"ttl": "5m", "stack": "example"})
	if lease.Secret == nil || lease.Secret.TTL != 5*time.Minute || lease.Secret.MaxTTL != 5*time.Minute {
		t.Fatal("expected a lease limited to five minutes")
	}
	if lease.Data["stack"] != "example" || lease.Data["token"].(string) == "" {
		t.Fatal("expected a service account token on the requested stack")
	}
}

func TestCredsAsKVSecret(t *testing.T) {
	m := newMount(t).grafana()
	m.write("role/r", map[string]any{"basic_role": "Viewer", "ttl": "15m", "max_ttl": "1h"})

	lease := m.do(logical.ReadOperation, "data/creds/r", nil)
	if lease.Secret == nil || lease.Secret.TTL != 15*time.Minute || lease.Secret.MaxTTL != time.Hour {
		t.Fatalf("lease: %+v", lease.Secret)
	}

	data := lease.Data["data"].(map[string]any)
	if data["token"] == "" || !strings.HasPrefix(data["token_name"].(string), "obao-r-") {
		t.Errorf("data: %v", data)
	}

	metadata := lease.Data["metadata"].(map[string]any)
	if metadata["version"] != m.clock.Unix() || metadata["created_time"] != "2026-01-01T12:00:00Z" || metadata["deletion_time"] != "" || metadata["destroyed"] != false {
		t.Errorf("metadata: %v", metadata)
	}

	if _, err := m.revoke(lease); err != nil {
		t.Fatal(err)
	}

	m.wantNames("")
	m.wantRecords(0)

	if _, err := m.try(logical.ReadOperation, "data/creds/unknown", nil); err == nil {
		t.Error("an unknown role gave no error")
	}
}
