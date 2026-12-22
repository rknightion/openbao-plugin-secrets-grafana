package grafanasecrets

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func TestRoleRefuses(t *testing.T) {
	const policy = "access_policy_token"

	for name, tc := range map[string]struct {
		cloud bool
		data  map[string]any
		want  string
	}{
		"rbac_roles, attached":  {false, map[string]any{"service_account": "a", "rbac_roles": "x"}, "need basic_role"},
		"teams, attached":       {false, map[string]any{"service_account": "a", "teams": "x"}, "need basic_role"},
		"teams on a policy":     {true, map[string]any{"credential_type": policy, "access_policy": "a", "teams": "x"}, "only for credential_type=service_account_token"},
		"rbac_roles on policy":  {true, map[string]any{"credential_type": policy, "access_policy": "a", "rbac_roles": "x"}, "only for credential_type=service_account_token"},
		"21 rbac_roles":         {false, map[string]any{"basic_role": "None", "rbac_roles": numberedNames(21)}, "at most 20"},
		"11 teams":              {false, map[string]any{"basic_role": "None", "teams": numberedNames(11)}, "at most 10"},
		"nothing":               {false, map[string]any{}, "exactly one of"},
		"both account fields":   {false, map[string]any{"service_account": "a", "basic_role": "Viewer"}, "exactly one of"},
		"unknown basic role":    {false, map[string]any{"basic_role": "viewer"}, "None, Viewer"},
		"stack in grafana":      {false, map[string]any{"basic_role": "Viewer", "stack": "example"}, "only for cloud mode"},
		"policy in grafana":     {false, map[string]any{"credential_type": policy, "access_policy": "a"}, "only in Grafana Cloud"},
		"policy field":          {false, map[string]any{"basic_role": "Viewer", "scopes": "a"}, "only for credential_type=access_policy_token"},
		"account field":         {true, map[string]any{"credential_type": policy, "basic_role": "Viewer"}, "only for credential_type=service_account_token"},
		"no stack":              {true, map[string]any{"basic_role": "Viewer"}, "stack is required"},
		"stack with a path":     {true, map[string]any{"basic_role": "Viewer", "stack": "../v1"}, "slug"},
		"scopes without realms": {true, map[string]any{"credential_type": policy, "scopes": "a"}, "both scopes and realms"},
		"attach and create":     {true, map[string]any{"credential_type": policy, "access_policy": "a", "scopes": "a", "realms": stackRealm}, "either access_policy"},
		"org by slug":           {true, map[string]any{"credential_type": policy, "scopes": "a", "realms": `[{"type":"org","identifier":"example"}]`}, "numeric ID"},
		"realm with a path":     {true, map[string]any{"credential_type": policy, "scopes": "a", "realms": `[{"type":"stack","identifier":"../v1"}]`}, "must be its slug"},
		"realm typing mistake":  {true, map[string]any{"credential_type": policy, "scopes": "a", "realms": `[{"type":"stack","id":"1"}]`}, "unknown field"},
		"subnet":                {true, map[string]any{"credential_type": policy, "scopes": "a", "realms": stackRealm, "allowed_subnets": "192.0.2.1"}, "192.0.2.1"},
		"ttl over max_ttl":      {false, map[string]any{"basic_role": "Viewer", "ttl": "2h", "max_ttl": "1h"}, "longer than max_ttl"},
		"unknown field":         {false, map[string]any{"basic_role": "Viewer", "ttll": "2h"}, "unknown field: ttll"},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMount(t)
			if tc.cloud {
				m.cloud()
			} else {
				m.grafana()
			}

			m.refuse("role/r", tc.data, tc.want)
		})
	}
}

func TestRoleTTLDefaults(t *testing.T) {
	m := newMount(t).grafana()

	for _, tc := range []struct {
		ttl, maxTTL         string
		wantTTL, wantMaxTTL int64
	}{
		{"", "", 3600, 3600},
		{"15m", "", 900, 900},
		{"", "30m", 1800, 1800},
		{"", "72h", 3600, 259200},
		{"15m", "1h", 900, 3600},
	} {
		data := map[string]any{"basic_role": "Viewer"}
		if tc.ttl != "" {
			data["ttl"] = tc.ttl
		}

		if tc.maxTTL != "" {
			data["max_ttl"] = tc.maxTTL
		}

		m.write("role/r", data)

		got := m.do(logical.ReadOperation, "role/r", nil).Data
		if got["ttl"] != tc.wantTTL || got["max_ttl"] != tc.wantMaxTTL {
			t.Errorf("%+v: got %v and %v", tc, got["ttl"], got["max_ttl"])
		}
	}
}

func TestRoleWriteReplacesAndLists(t *testing.T) {
	m := newMount(t).cloud()
	resp := m.write("role/r", map[string]any{
		"credential_type": "access_policy_token", "scopes": "metrics:write,accesspolicies:write", "realms": stackRealm,
	})

	if len(resp.Warnings) != 1 || !strings.Contains(resp.Warnings[0], "outlive its lease") {
		t.Errorf("warnings: %v", resp.Warnings)
	}

	m.write("role/r", map[string]any{"credential_type": "access_policy_token", "access_policy": "existing"})

	if got := m.do(logical.ReadOperation, "role/r", nil).Data; got["scopes"] != nil || got["access_policy"] != "existing" {
		t.Errorf("role: %v", got)
	}

	if got := m.do(logical.ListOperation, "role/", nil).Data["keys"].([]string); len(got) != 1 || got[0] != "r" {
		t.Errorf("roles: %v", got)
	}

	m.do(logical.DeleteOperation, "role/r", nil)

	if got := m.do(logical.ReadOperation, "role/r", nil); got != nil {
		t.Errorf("deleted role: %v", got)
	}
}

func numberedNames(n int) []any {
	names := make([]any, 0, n)
	for i := range n {
		names = append(names, "name-"+strconv.Itoa(i))
	}

	return names
}

func TestRoleKeepsRBACRolesAndTeams(t *testing.T) {
	m := newMount(t).grafana()
	m.write("role/most", map[string]any{"basic_role": "None", "rbac_roles": numberedNames(20), "teams": numberedNames(10)})
	m.write("role/r", map[string]any{"basic_role": "None", "rbac_roles": "b,a,b", "teams": []any{"Dev, Ops", "Dev, Ops"}})

	got := m.do(logical.ReadOperation, "role/r", nil).Data
	if fmt.Sprintf("%q %q", got["rbac_roles"], got["teams"]) != `["b" "a"] ["Dev, Ops"]` {
		t.Errorf("rbac_roles %q, teams %q", got["rbac_roles"], got["teams"])
	}
}
