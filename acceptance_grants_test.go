//go:build acceptance

package grafanasecrets

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestAcceptanceGrants gives created accounts a team and an RBAC role on a real
// stack: in cloud mode, and in grafana mode with a parent that may add members
// to that one team only.
func TestAcceptanceGrants(t *testing.T) {
	s := newStack(t)

	// The test sets up the stack with an Admin account of its own.
	name := newName("acceptance")
	admin := s.account(name, "Admin")

	_, token, err := s.operator.createAccountToken(t.Context(), s.slug, admin.ID, name, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	at := s.client(s.url, token)

	// add creates something, and deletes it at the end.
	add := func(path string, in, out any, remove func() string) {
		t.Helper()

		if err := at.retryOn(t.Context(), http.StatusUnauthorized, func() error {
			return at.do(t.Context(), "setup", http.MethodPost, path, nil, in, out)
		}); err != nil {
			t.Fatal(err)
		}

		t.Cleanup(func() {
			if err := at.do(context.Background(), "setup", http.MethodDelete, remove(), nil, nil, nil); err != nil {
				t.Errorf("DELETE BY HAND: %s: %v", remove(), err)
			}
		})
	}

	teams := map[string]string{}

	for _, suffix := range []string{"", "-other"} {
		var team struct {
			UID string `json:"uid"`
		}

		add("/api/teams", map[string]any{"name": name + suffix}, &team, func() string { return "/api/teams/" + team.UID })

		found, err := at.findTeam(t.Context(), name+suffix)
		if err != nil || found == nil {
			t.Fatalf("finding the team: %v, %v", found, err)
		}

		teams[suffix] = found.ID
	}

	add("/api/folders", map[string]any{"uid": name, "title": name}, nil, func() string { return "/api/folders/" + name })

	if err := at.do(t.Context(), "setup", http.MethodPost, "/api/access-control/folders/"+name+"/teams/"+teams[""], nil, map[string]any{"permission": "Edit"}, nil); err != nil {
		t.Fatal(err)
	}

	customRole := func(suffix string, permissions ...map[string]any) string {
		t.Helper()

		var role struct {
			UID string `json:"uid"`
		}

		add("/api/access-control/roles", map[string]any{"name": "custom:" + name + suffix, "version": 1, "global": false, "permissions": permissions},
			&role, func() string { return "/api/access-control/roles/" + role.UID + "?force=true" })

		return role.UID
	}
	permission := func(action, scope string) map[string]any {
		if scope == "" {
			return map[string]any{"action": action}
		}

		return map[string]any{"action": action, "scope": scope}
	}

	customRole("-reader", permission("reports:read", "reports:*"))

	// check issues a credential and uses it at once, without trying again.
	check := func(role string, want map[string]int) {
		t.Helper()

		lease := s.run(logical.ReadOperation, "creds/"+role, nil)
		c := s.client(s.url, lease.Data["token"].(string))

		for path, status := range want {
			got := http.StatusOK
			if err := c.do(t.Context(), "check", http.MethodGet, path, nil, nil, nil); err != nil {
				got = statusOf(err)
			}

			if got != status {
				t.Errorf("%s: %s: HTTP %d, want %d", role, path, got, status)
			}
		}

		s.revoke(lease)
	}

	_, parent := s.parent("stacks:read", "stack-service-accounts:write")
	s.run(logical.UpdateOperation, "config", map[string]any{"mode": "cloud", "token": parent})
	s.run(logical.UpdateOperation, "role/both", map[string]any{
		"basic_role": "None", "teams": name, "rbac_roles": "custom:" + name + "-reader", "stack": s.slug, "ttl": "15m",
	})
	s.run(logical.UpdateOperation, "role/neither", map[string]any{"basic_role": "None", "stack": s.slug, "ttl": "15m"})

	folder := "/api/folders/" + name

	check("both", map[string]int{folder: http.StatusOK, "/api/reports": http.StatusOK})
	check("neither", map[string]int{folder: http.StatusForbidden, "/api/reports": http.StatusForbidden})

	var helpers struct {
		TotalCount *int `json:"totalCount"`
	}
	if err := s.operator.do(t.Context(), "check", http.MethodGet, accountsPath(s.slug)+"/search", url.Values{"query": {helperPrefix}}, nil, &helpers); err != nil {
		t.Fatal(err)
	}

	if records, _ := s.storage.List(t.Context(), cleanupPrefix); helpers.TotalCount == nil || *helpers.TotalCount != 0 || len(records) != 0 {
		t.Errorf("helpers left: %v; records left: %v", helpers.TotalCount, records)
	}

	// A limited parent, in grafana mode.
	uid := customRole("-parent",
		permission("serviceaccounts:read", "serviceaccounts:*"), permission("serviceaccounts:write", "serviceaccounts:*"),
		permission("serviceaccounts:create", ""), permission("serviceaccounts:delete", "serviceaccounts:*"),
		permission("teams:read", "teams:id:"+teams[""]), permission("teams.permissions:write", "teams:id:"+teams[""]))
	limited := s.account(name+"-limited", "None")

	if err := at.setRBACRoles(t.Context(), limited.ID, []string{uid}); err != nil {
		t.Fatal(err)
	}

	_, token, err = s.operator.createAccountToken(t.Context(), s.slug, limited.ID, name+"-limited", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	s.storage = &logical.InmemStorage{}
	s.run(logical.UpdateOperation, "config", map[string]any{"url": s.url, "token": token})
	s.run(logical.UpdateOperation, "role/team", map[string]any{"basic_role": "None", "teams": name, "ttl": "15m"})
	s.run(logical.UpdateOperation, "role/other", map[string]any{"basic_role": "None", "teams": name + "-other", "ttl": "15m"})

	check("team", map[string]int{folder: http.StatusOK, "/api/reports": http.StatusForbidden})

	if _, err := s.b.HandleRequest(t.Context(), &logical.Request{Operation: logical.ReadOperation, Path: "creds/other", Storage: s.storage}); err == nil || !strings.Contains(err.Error(), "does not exist, or the parent lacks permission") {
		t.Errorf("a team that the parent may not use: %v", err)
	}
}
