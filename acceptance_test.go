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

// TestAcceptance runs cloud mode against a real Grafana Cloud stack. It makes
// its own parent in that stack's realm and deletes everything it made. The
// token it is given is only read from, never rotated.
//
//	OPENBAO_ACC=1 GRAFANA_CLOUD_TOKEN=... GRAFANA_CLOUD_STACK=example \
//	  go test -tags acceptance -run TestAcceptance -v .
//
// That token needs stacks:read, accesspolicies:read, accesspolicies:write,
// accesspolicies:delete and stack-service-accounts:write.
func TestAcceptance(t *testing.T) {
	if os.Getenv("OPENBAO_ACC") != "1" {
		t.Skip("set OPENBAO_ACC=1 to use a real Grafana Cloud stack")
	}

	stack, operatorToken := os.Getenv("GRAFANA_CLOUD_STACK"), os.Getenv("GRAFANA_CLOUD_TOKEN")
	if stack == "" || operatorToken == "" {
		t.Fatal("GRAFANA_CLOUD_STACK and GRAFANA_CLOUD_TOKEN are required")
	}

	b := newBackend("dev", "acceptance")
	storage := &logical.InmemStorage{}

	if err := b.Setup(t.Context(), &logical.BackendConfig{
		Logger:      hclog.NewNullLogger(),
		System:      &logical.StaticSystemView{DefaultLeaseTTLVal: time.Hour, MaxLeaseTTLVal: 24 * time.Hour},
		StorageView: storage,
	}); err != nil {
		t.Fatal(err)
	}

	operator, err := b.newClient(&config{URL: defaultCloudURL, Token: operatorToken})
	if err != nil {
		t.Fatal(err)
	}

	var instance struct {
		ID         int    `json:"id"`
		URL        string `json:"url"`
		RegionSlug string `json:"regionSlug"`
	}
	if err := operator.do(t.Context(), "get_stack", http.MethodGet, "/instances/"+stack, nil, nil, &instance); err != nil {
		t.Fatal(err)
	}

	region, realms := instance.RegionSlug, []realm{{Type: "stack", Identifier: strconv.Itoa(instance.ID)}}
	parentName := newName("acceptance")

	policy, err := operator.createPolicy(t.Context(), region, parentName, policySpec{
		Scopes: []string{"accesspolicies:read", "accesspolicies:write", "accesspolicies:delete", "stack-service-accounts:write"},
		Realms: realms,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := operator.deleteIdentity(context.Background(), target{Type: typeAccessPolicy, Region: region}, policy.ID); err != nil {
			t.Errorf("DELETE BY HAND: access policy %s: %v", parentName, err)
		}
	})

	_, parent, err := operator.createPolicyToken(t.Context(), region, policy.ID, "first", time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	run := func(op logical.Operation, path string, data map[string]any) *logical.Response {
		t.Helper()

		resp, err := b.HandleRequest(t.Context(), &logical.Request{Operation: op, Path: path, Data: data, Storage: storage})
		if err != nil {
			t.Fatalf("%s %s: %v", op, path, err)
		}

		return resp
	}

	// status calls Grafana with an issued token.
	status := func(base, path, token string) int {
		t.Helper()

		c, err := b.newClient(&config{URL: strings.TrimRight(base, "/"), Token: token})
		if err != nil {
			t.Fatal(err)
		}

		if err := c.do(t.Context(), "check", http.MethodGet, path, nil, nil, nil); err != nil {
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
		"credential_type": "access_policy_token", "scopes": "accesspolicies:read", "realms": `[{"type":"stack","identifier":"` + strconv.Itoa(instance.ID) + `"}]`, "ttl": "15m",
	})
	run(logical.UpdateOperation, "role/attached-policy", map[string]any{"credential_type": "access_policy_token", "access_policy": parentName, "ttl": "15m"})
	run(logical.UpdateOperation, "role/account", map[string]any{"basic_role": "Viewer", "stack": stack, "ttl": "15m"})

	accountName := newName("acceptance-target")

	account, err := operator.createAccount(t.Context(), stack, accountName, "Viewer")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := operator.deleteIdentity(context.Background(), target{Type: typeServiceAccount, Stack: stack}, account.ID); err != nil {
			t.Errorf("DELETE BY HAND: service account %s: %v", accountName, err)
		}
	})

	run(logical.UpdateOperation, "role/attached-account", map[string]any{"service_account": accountName, "stack": stack, "ttl": "15m"})

	for _, tc := range []struct{ role, base, path string }{
		{"policy", defaultCloudURL, "/v1/accesspolicies?region=" + region},
		{"attached-policy", defaultCloudURL, "/v1/accesspolicies?region=" + region},
		{"account", instance.URL, "/api/search"},
		{"attached-account", instance.URL, "/api/search"},
	} {
		lease := run(logical.ReadOperation, "creds/"+tc.role, nil)
		token := lease.Data["token"].(string)
		wantStatus(tc.role+" issued", tc.base, tc.path, token, http.StatusOK)

		if _, err := b.HandleRequest(t.Context(), &logical.Request{Operation: logical.RevokeOperation, Secret: lease.Secret, Storage: storage}); err != nil {
			t.Fatal(err)
		}

		wantStatus(tc.role+" revoked", tc.base, tc.path, token, http.StatusUnauthorized)
	}

	// Grafana must enforce the limits, not only accept them.
	selector := `{env="dev"}`
	run(logical.UpdateOperation, "role/limited", map[string]any{
		"credential_type": "access_policy_token", "scopes": "accesspolicies:read,metrics:read", "ttl": "15m",
		"realms":          `[{"type":"stack","identifier":"` + strconv.Itoa(instance.ID) + `","labelPolicies":[{"selector":"{env=\"dev\"}"}]}]`,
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

	c, err := b.newClient(&config{URL: defaultCloudURL, Token: operatorToken})
	if err != nil {
		t.Fatal(err)
	}

	tokens, err := c.policyTokens(t.Context(), region, policy.ID)
	if err != nil || len(tokens) != 1 {
		t.Errorf("tokens on the parent policy: %d, want only the rotated one (%v)", len(tokens), err)
	}
}
