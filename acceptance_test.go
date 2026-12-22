//go:build acceptance

package grafanasecrets

import (
	"context"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// stack is a real Grafana Cloud stack, and an engine to use it with. The token
// from the environment is the operator's: the tests make their own parents with
// it, and never rotate it.
type stack struct {
	*testing.T

	b        *backend
	storage  *logical.InmemStorage
	operator *client

	slug, id, url, region string
}

func newStack(t *testing.T) *stack {
	t.Helper()

	if os.Getenv("OPENBAO_ACC") != "1" {
		t.Skip("set OPENBAO_ACC=1 to use a real Grafana Cloud stack")
	}

	s := &stack{T: t, slug: os.Getenv("GRAFANA_CLOUD_STACK"), b: newBackend("dev", "acceptance"), storage: &logical.InmemStorage{}}

	token := os.Getenv("GRAFANA_CLOUD_TOKEN")
	if s.slug == "" || token == "" {
		t.Fatal("GRAFANA_CLOUD_STACK and GRAFANA_CLOUD_TOKEN are required")
	}

	if err := s.b.Setup(t.Context(), &logical.BackendConfig{
		Logger:      hclog.NewNullLogger(),
		System:      &logical.StaticSystemView{DefaultLeaseTTLVal: time.Hour, MaxLeaseTTLVal: 24 * time.Hour},
		StorageView: s.storage,
	}); err != nil {
		t.Fatal(err)
	}

	s.operator = s.client(defaultCloudURL, token)

	var instance struct {
		ID         int    `json:"id"`
		URL        string `json:"url"`
		RegionSlug string `json:"regionSlug"`
	}
	if err := s.operator.do(t.Context(), "get_stack", http.MethodGet, "/instances/"+s.slug, nil, nil, &instance); err != nil {
		t.Fatal(err)
	}

	s.id, s.url, s.region = strconv.Itoa(instance.ID), strings.TrimRight(instance.URL, "/"), instance.RegionSlug

	return s
}

func (s *stack) client(base, token string) *client {
	s.Helper()

	c, err := s.b.newClient(&config{URL: base, Token: token})
	if err != nil {
		s.Fatal(err)
	}

	return c
}

// parent makes an access policy in the stack's realm, with a token named first.
func (s *stack) parent(scopes ...string) (*object, string) {
	s.Helper()

	name := newName("acceptance")

	policy, err := s.operator.createPolicy(s.Context(), s.region, name, policySpec{Scopes: scopes, Realms: []realm{{Type: "stack", Identifier: s.id}}})
	if err != nil {
		s.Fatal(err)
	}

	s.Cleanup(func() {
		if err := s.operator.deleteIdentity(context.Background(), target{Type: typeAccessPolicy, Region: s.region}, policy.ID); err != nil {
			s.Errorf("DELETE BY HAND: access policy %s: %v", name, err)
		}
	})

	_, token, err := s.operator.createPolicyToken(s.Context(), s.region, policy.ID, "first", time.Hour, time.Now())
	if err != nil {
		s.Fatal(err)
	}

	return &object{ID: policy.ID, Name: name}, token
}

// account makes a service account on the stack.
func (s *stack) account(name, role string) *object {
	s.Helper()

	account, err := s.operator.createAccount(s.Context(), s.slug, name, role)
	if err != nil {
		s.Fatal(err)
	}

	s.Cleanup(func() {
		if err := s.operator.deleteIdentity(context.Background(), target{Type: typeServiceAccount, Stack: s.slug}, account.ID); err != nil {
			s.Errorf("DELETE BY HAND: service account %s: %v", name, err)
		}
	})

	return account
}

func (s *stack) run(op logical.Operation, path string, data map[string]any) *logical.Response {
	s.Helper()

	resp, err := s.b.HandleRequest(s.Context(), &logical.Request{Operation: op, Path: path, Data: data, Storage: s.storage})
	if err != nil {
		s.Fatalf("%s %s: %v", op, path, err)
	}

	return resp
}

func (s *stack) revoke(lease *logical.Response) {
	s.Helper()

	if _, err := s.b.HandleRequest(s.Context(), &logical.Request{Operation: logical.RevokeOperation, Secret: lease.Secret, Storage: s.storage}); err != nil {
		s.Fatal(err)
	}
}

// TestAcceptance runs cloud mode against a real Grafana Cloud stack, and deletes
// everything it made.
//
//	OPENBAO_ACC=1 GRAFANA_CLOUD_TOKEN=... GRAFANA_CLOUD_STACK=example \
//	  go test -tags acceptance -run TestAcceptance -v .
//
// That token needs stacks:read, accesspolicies:read, accesspolicies:write,
// accesspolicies:delete and stack-service-accounts:write.
func TestAcceptance(t *testing.T) {
	s := newStack(t)
	b, storage, operator, region, run := s.b, s.storage, s.operator, s.region, s.run

	policy, parent := s.parent("accesspolicies:read", "accesspolicies:write", "accesspolicies:delete", "stack-service-accounts:write")
	parentName := policy.Name

	// status calls Grafana with an issued token.
	status := func(base, path, token string) int {
		t.Helper()

		if err := s.client(base, token).do(t.Context(), "check", http.MethodGet, path, nil, nil, nil); err != nil {
			return statusOf(err)
		}

		return http.StatusOK
	}

	wantStatus := func(what, base, path, token string, want int) {
		t.Helper()

		got := 0
		for range 15 {
			if got = status(base, path, token); got == want {
				return
			}

			time.Sleep(time.Second)
		}

		t.Errorf("%s: HTTP %d, want %d", what, got, want)
	}

	run(logical.UpdateOperation, "config", map[string]any{
		"mode": "cloud", "token": parent, "region": region, "parent_identity": parentName, "parent_token_name": "first",
	})

	resp := run(logical.UpdateOperation, "config/rotate-root", nil)
	t.Logf("rotated; warnings: %v", resp.Warnings)
	wantStatus("old parent", defaultCloudURL, "/v1/accesspolicies?region="+region, parent, http.StatusUnauthorized)

	run(logical.UpdateOperation, "role/policy", map[string]any{
		"credential_type": "access_policy_token", "scopes": "accesspolicies:read", "realms": `[{"type":"stack","identifier":"` + s.id + `"}]`, "ttl": "15m",
	})
	run(logical.UpdateOperation, "role/attached-policy", map[string]any{"credential_type": "access_policy_token", "access_policy": parentName, "ttl": "15m"})
	run(logical.UpdateOperation, "role/account", map[string]any{"basic_role": "Viewer", "stack": s.slug, "ttl": "15m"})

	accountName := newName("acceptance-target")
	s.account(accountName, "Viewer")

	run(logical.UpdateOperation, "role/attached-account", map[string]any{"service_account": accountName, "stack": s.slug, "ttl": "15m"})

	for _, tc := range []struct{ role, base, path string }{
		{"policy", defaultCloudURL, "/v1/accesspolicies?region=" + region},
		{"attached-policy", defaultCloudURL, "/v1/accesspolicies?region=" + region},
		{"account", s.url, "/api/search"},
		{"attached-account", s.url, "/api/search"},
	} {
		lease := run(logical.ReadOperation, "creds/"+tc.role, nil)
		token := lease.Data["token"].(string)
		wantStatus(tc.role+" issued", tc.base, tc.path, token, http.StatusOK)

		s.revoke(lease)

		wantStatus(tc.role+" revoked", tc.base, tc.path, token, http.StatusUnauthorized)
	}

	// Grafana must enforce the limits, not only accept them.
	selector := `{env="dev"}`
	run(logical.UpdateOperation, "role/limited", map[string]any{
		"credential_type": "access_policy_token", "scopes": "accesspolicies:read,metrics:read", "ttl": "15m",
		"realms":          `[{"type":"stack","identifier":"` + s.id + `","labelPolicies":[{"selector":"{env=\"dev\"}"}]}]`,
		"allowed_subnets": "192.0.2.0/24",
	})

	limited := run(logical.ReadOperation, "creds/limited", nil)

	var stored struct {
		Realms     []realm `json:"realms"`
		Conditions struct {
			AllowedSubnets []string `json:"allowedSubnets"`
		} `json:"conditions"`
	}
	if err := operator.do(t.Context(), "get_policy", http.MethodGet, "/v1/accesspolicies/"+limited.Data["identity_id"].(string), regionQuery(region), nil, &stored); err != nil {
		t.Fatal(err)
	}

	if len(stored.Realms) != 1 || len(stored.Realms[0].LabelPolicies) != 1 || stored.Realms[0].LabelPolicies[0].Selector != selector || len(stored.Conditions.AllowedSubnets) != 1 {
		t.Errorf("Grafana stored %+v", stored)
	}

	if got := status(defaultCloudURL, "/v1/accesspolicies?region="+region, limited.Data["token"].(string)); got != http.StatusUnauthorized && got != http.StatusForbidden {
		t.Errorf("a token used from outside its subnets: HTTP %d", got)
	}

	// Config that points elsewhere leaves the policy to the periodic task.
	cfg, err := getConfig(t.Context(), storage)
	if err != nil {
		t.Fatal(err)
	}

	elsewhere := *cfg
	elsewhere.URL = "https://grafana.example.com"

	for _, step := range []struct {
		cfg *config
		op  logical.Operation
	}{{&elsewhere, logical.RevokeOperation}, {cfg, logical.RollbackOperation}} {
		if err := putJSON(t.Context(), storage, configKey, step.cfg); err != nil {
			t.Fatal(err)
		}

		if _, err := b.HandleRequest(t.Context(), &logical.Request{Operation: step.op, Secret: limited.Secret, Storage: storage}); err != nil {
			t.Fatal(err)
		}
	}

	if left, err := operator.findPolicy(t.Context(), region, limited.Data["token_name"].(string)); err != nil || left != nil {
		t.Errorf("after the periodic task: %v, %v", left, err)
	}

	if left, _ := storage.List(t.Context(), cleanupPrefix); len(left) != 0 {
		t.Errorf("cleanup records left: %v", left)
	}

	tokens, err := operator.policyTokens(t.Context(), region, policy.ID)
	if err != nil || len(tokens) != 1 {
		t.Errorf("tokens on the parent policy: %d, want only the rotated one (%v)", len(tokens), err)
	}
}
