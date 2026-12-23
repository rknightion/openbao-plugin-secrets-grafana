//go:build integration

// Package integration runs the compiled plugin inside a real OpenBao server
// against a real Grafana. Run it with: just test-integration
package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/api/v2"
)

const (
	pluginName    = "openbao-plugin-secrets-grafana"
	pluginVersion = "1.2.3"
	pluginCommit  = "deadbeef"
	rootToken     = "root"
)

func requireEnv(t *testing.T, name string) string {
	t.Helper()

	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("%s is not set; run this suite with: just test-integration", name)
	}

	return value
}

// grafana is the Grafana under test, called as its admin.
type grafana struct {
	*testing.T
	url, password string
	// tokenSeconds is the lifetime of the tokens that account makes. 0 is no
	// expiry.
	tokenSeconds int
}

// call sends a request as the admin, or with a token if one is given.
func (g grafana) call(token, method, path string, in, out any) int {
	g.Helper()

	body, err := json.Marshal(in)
	if err != nil {
		g.Fatal(err)
	}

	req, err := http.NewRequestWithContext(g.Context(), method, g.url+path, bytes.NewReader(body))
	if err != nil {
		g.Fatal(err)
	}

	req.Header.Set("Content-Type", "application/json")

	if token == "" {
		req.SetBasicAuth("admin", g.password)
	} else {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		g.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		g.Fatal(err)
	}

	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			g.Fatalf("%s %s: HTTP %d: %v", method, path, resp.StatusCode, err)
		}
	}

	return resp.StatusCode
}

type item struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	Key  string `json:"key"`
}

// account creates a service account with one token, and removes it at the end.
func (g grafana) account(name, role string) (int, string) {
	g.Helper()

	var account, token item
	if status := g.call("", "POST", "/api/serviceaccounts", map[string]any{"name": name, "role": role}, &account); status != http.StatusCreated {
		g.Fatalf("creating %s: HTTP %d", name, status)
	}

	path := "/api/serviceaccounts/" + strconv.Itoa(account.ID)
	g.Cleanup(func() {
		req, _ := http.NewRequestWithContext(context.Background(), "DELETE", g.url+path, nil)
		req.SetBasicAuth("admin", g.password)

		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	})

	if status := g.call("", "POST", path+"/tokens", map[string]any{"name": name + "-token", "secondsToLive": g.tokenSeconds}, &token); status != http.StatusOK && status != http.StatusCreated {
		g.Fatalf("creating a token for %s: HTTP %d", name, status)
	}

	return account.ID, token.Key
}

func (g grafana) tokenNames(accountID int) []string {
	g.Helper()

	var tokens []item

	g.call("", "GET", fmt.Sprintf("/api/serviceaccounts/%d/tokens", accountID), nil, &tokens)

	names := make([]string, 0, len(tokens))
	for _, token := range tokens {
		names = append(names, token.Name)
	}

	return names
}

func (g grafana) accountExists(name string) bool {
	g.Helper()

	var found struct {
		ServiceAccounts []item `json:"serviceAccounts"`
	}

	g.call("", "GET", "/api/serviceaccounts/search?query="+name, nil, &found)

	return len(found.ServiceAccounts) > 0
}

// works reports whether Grafana accepts a token.
func (g grafana) works(token string) bool {
	g.Helper()

	switch status := g.call(token, "GET", "/api/search", nil, nil); status {
	case http.StatusOK:
		return true
	case http.StatusUnauthorized:
		return false
	default:
		g.Fatalf("GET /api/search: HTTP %d", status)

		return false
	}
}

// buildPlugin compiles the plugin into dir and returns its checksum.
func buildPlugin(t *testing.T, dir string) string {
	t.Helper()

	binary := filepath.Join(dir, pluginName)
	build := exec.Command("go", "build",
		"-ldflags", "-X main.version="+pluginVersion+" -X main.commit="+pluginCommit,
		"-o", binary, "../cmd/"+pluginName)
	build.Env = append(os.Environ(), "CGO_ENABLED=0")

	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building: %v\n%s", err, out)
	}

	if out, err := exec.Command(binary, "--version").Output(); err != nil || string(out) != pluginName+" 1.2.3 (commit deadbeef)\n" {
		t.Fatalf("--version: %q, %v", out, err)
	}

	content, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256(content)

	return hex.EncodeToString(sum[:])
}

// mountPlugin registers and mounts the plugin as an operator would.
func mountPlugin(t *testing.T, client *api.Client, checksum string) {
	t.Helper()

	err := client.Sys().RegisterPlugin(&api.RegisterPluginInput{
		Name: pluginName, Type: api.PluginTypeSecrets, Command: pluginName,
		SHA256: checksum, Version: "v" + pluginVersion,
	})
	if err != nil {
		t.Fatal(err)
	}

	err = client.Sys().Mount("grafana", &api.MountInput{Type: pluginName, Config: api.MountConfigInput{PluginVersion: "v" + pluginVersion}})
	if err != nil {
		t.Fatal(err)
	}
}

// startBao builds the plugin, registers it as an operator would, and returns a
// client for the server.
func startBao(t *testing.T) *api.Client {
	t.Helper()

	dir := t.TempDir()
	checksum := buildPlugin(t, dir)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	address := listener.Addr().String()
	_ = listener.Close()

	var logs bytes.Buffer

	server := exec.Command(requireEnv(t, "BAO_BIN"), "server", "-dev",
		"-dev-root-token-id="+rootToken, "-dev-listen-address="+address, "-dev-plugin-dir="+dir, "-dev-no-store-token")
	server.Stdout, server.Stderr = &logs, &logs

	if err := server.Start(); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		_ = server.Process.Kill()
		_ = server.Wait()

		if t.Failed() {
			t.Log(logs.String())
		}
	})

	config := api.DefaultConfig()
	config.Address = "http://" + address

	client, err := api.NewClient(config)
	if err != nil {
		t.Fatal(err)
	}

	client.SetToken(rootToken)
	eventually(t, 30*time.Second, "OpenBao is ready", func() bool {
		health, err := client.Sys().Health()

		return err == nil && health.Initialized && !health.Sealed
	})

	mountPlugin(t, client, checksum)

	return client
}

func eventually(t *testing.T, limit time.Duration, what string, ready func() bool) {
	t.Helper()

	for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		if ready() {
			return
		}
	}

	t.Fatalf("waited %s, but not: %s", limit, what)
}

func TestPlugin(t *testing.T) {
	g := grafana{T: t, url: strings.TrimRight(requireEnv(t, "GRAFANA_URL"), "/"), password: requireEnv(t, "GRAFANA_ADMIN_PASSWORD")}
	bao := startBao(t)

	write := func(path string, data map[string]any) *api.Secret {
		t.Helper()

		secret, err := bao.Logical().Write("grafana/"+path, data)
		if err != nil {
			t.Fatal(err)
		}

		return secret
	}
	issue := func(role string) *api.Secret {
		t.Helper()

		secret, err := bao.Logical().Read("grafana/creds/" + role)
		if err != nil {
			t.Fatal(err)
		}

		return secret
	}
	revoke := func(lease *api.Secret) {
		t.Helper()

		// Sync makes OpenBao report a failure instead of queueing it.
		if err := bao.Sys().RevokeWithOptions(&api.RevokeOptions{LeaseID: lease.LeaseID, Sync: true}); err != nil {
			t.Fatal(err)
		}
	}

	brokerID, parent := g.account("broker", "Admin")
	deployerID, _ := g.account("ci-deployer", "Editor")

	write("config", map[string]any{"url": g.url, "token": parent, "parent_identity": "broker", "parent_token_name": "broker-token"})

	t.Run("existing service account", func(t *testing.T) {
		write("role/ci", map[string]any{"service_account": "ci-deployer", "ttl": "15m", "max_ttl": "1h"})

		lease := issue("ci")
		token := lease.Data["token"].(string)

		if lease.LeaseDuration != 900 || !g.works(token) {
			t.Fatalf("lease of %d seconds, works: %v", lease.LeaseDuration, g.works(token))
		}

		if renewed, err := bao.Sys().Renew(lease.LeaseID, 1800); err != nil || renewed.LeaseDuration != 1800 {
			t.Fatalf("renewing: %+v, %v", renewed, err)
		}

		revoke(lease)

		if g.works(token) || len(g.tokenNames(deployerID)) != 1 {
			t.Fatalf("after revoking: works %v, tokens %v", g.works(token), g.tokenNames(deployerID))
		}
	})

	t.Run("service account for each lease", func(t *testing.T) {
		write("role/dashboards", map[string]any{"basic_role": "Editor", "ttl": "15m"})

		lease := issue("dashboards")
		token, name := lease.Data["token"].(string), lease.Data["token_name"].(string)

		if !g.works(token) || !g.accountExists(name) {
			t.Fatal("the credential does not work")
		}

		revoke(lease)

		if g.works(token) || g.accountExists(name) {
			t.Fatal("something is left after revoking")
		}
	})

	t.Run("shorter ttl", func(t *testing.T) {
		lease, err := bao.Logical().ReadWithData("grafana/creds/ci", map[string][]string{"ttl": {"5m"}})
		if err != nil {
			t.Fatal(err)
		}

		if lease.LeaseDuration != 300 || lease.Data["url"] != g.url || !g.works(lease.Data["token"].(string)) {
			t.Errorf("lease of %d seconds, url %v", lease.LeaseDuration, lease.Data["url"])
		}

		revoke(lease)
	})

	t.Run("KV version 2 client", func(t *testing.T) {
		secret, err := bao.KVv2("grafana").Get(t.Context(), "creds/ci")
		if err != nil {
			t.Fatal(err)
		}

		if token, _ := secret.Data["token"].(string); !g.works(token) || secret.VersionMetadata.Version == 0 || secret.VersionMetadata.CreatedTime.IsZero() {
			t.Errorf("works: %v, metadata: %+v", g.works(token), secret.VersionMetadata)
		}

		if renewed, err := bao.Sys().Renew(secret.Raw.LeaseID, 0); err != nil || renewed.LeaseDuration == 0 {
			t.Errorf("renewing: %+v, %v", renewed, err)
		}

		revoke(secret.Raw)

		if g.works(secret.Data["token"].(string)) {
			t.Error("the token works after revoking")
		}
	})

	t.Run("team", func(t *testing.T) {
		var team struct {
			ID int `json:"teamId"`
		}

		if status := g.call("", "POST", "/api/teams", map[string]any{"name": "ci-dashboards"}, &team); status != http.StatusOK {
			t.Fatalf("creating a team: HTTP %d", status)
		}

		folders := []string{"allowed", "other"}
		for _, folder := range folders {
			g.call("", "POST", "/api/folders", map[string]any{"uid": folder, "title": folder}, nil)
			// Only the team below, without the default for Viewers and Editors.
			g.call("", "POST", "/api/folders/"+folder+"/permissions", map[string]any{"items": []any{}}, nil)
		}

		g.call("", "POST", "/api/folders/allowed/permissions", map[string]any{"items": []any{map[string]any{"teamId": team.ID, "permission": 2}}}, nil)

		write("role/team", map[string]any{"basic_role": "None", "teams": "ci-dashboards", "ttl": "15m"})

		lease := issue("team")
		token := lease.Data["token"].(string)

		// The very first calls must work.
		edit := func(folder string) int {
			return g.call(token, "POST", "/api/dashboards/db", map[string]any{"dashboard": map[string]any{"title": "x"}, "folderUid": folder}, nil)
		}
		if status := edit("allowed"); status != http.StatusOK {
			t.Errorf("the team's folder: HTTP %d", status)
		}

		if status := edit("other"); status != http.StatusForbidden {
			t.Errorf("another folder: HTTP %d", status)
		}

		revoke(lease)

		// The admin who created the team stays in it.
		var members []struct {
			Login string `json:"login"`
		}
		if g.call("", "GET", fmt.Sprintf("/api/teams/%d/members", team.ID), nil, &members); len(members) != 1 || members[0].Login != "admin" {
			t.Errorf("members left: %v", members)
		}

		write("role/rbac", map[string]any{"basic_role": "None", "rbac_roles": "fixed:reports:reader"})

		if _, err := bao.Logical().Read("grafana/creds/rbac"); err == nil || !strings.Contains(err.Error(), "no RBAC roles") {
			t.Errorf("got %v, want an error that says there are no RBAC roles", err)
		}
	})

	t.Run("periodic cleanup", func(t *testing.T) {
		lease := issue("dashboards")
		name := lease.Data["token_name"].(string)

		// The same Grafana under another name, so the engine must leave the
		// lease's account alone until config points back.
		write("config", map[string]any{"url": strings.Replace(g.url, "127.0.0.1", "localhost", 1), "token": parent})
		revoke(lease)

		if !g.accountExists(name) {
			t.Fatal("deleted through an address that the record does not name")
		}

		write("config", map[string]any{"url": g.url, "token": parent, "parent_identity": "broker", "parent_token_name": "broker-token"})
		eventually(t, 150*time.Second, "the periodic task deleted "+name, func() bool { return !g.accountExists(name) })
	})

	t.Run("rotate the parent", func(t *testing.T) {
		secret := write("config/rotate-root", nil)
		names := g.tokenNames(brokerID)

		if g.works(parent) || len(names) != 1 || names[0] != secret.Data["parent_token_name"] {
			t.Fatalf("old parent works: %v; tokens %v", g.works(parent), names)
		}

		revoke(issue("dashboards"))
	})

	t.Run("deleted service account", func(t *testing.T) {
		id, _ := g.account("short-lived", "Viewer")
		write("role/gone", map[string]any{"service_account": "short-lived"})
		lease := issue("gone")
		g.call("", "DELETE", fmt.Sprintf("/api/serviceaccounts/%d", id), nil, nil)
		revoke(lease)
	})

	t.Run("disabled service account", func(t *testing.T) {
		id, _ := g.account("switched-off", "Viewer")
		write("role/off", map[string]any{"service_account": "switched-off"})
		lease := issue("off")
		g.call("", "PATCH", fmt.Sprintf("/api/serviceaccounts/%d", id), map[string]any{"isDisabled": true}, nil)

		if _, err := bao.Logical().Read("grafana/creds/off"); err == nil || !strings.Contains(err.Error(), "is disabled in Grafana") {
			t.Errorf("got %v, want an error that says the account is disabled", err)
		}

		revoke(lease)

		if names := g.tokenNames(id); len(names) != 1 {
			t.Errorf("tokens left: %v", names)
		}
	})

	t.Run("parent without the rights", func(t *testing.T) {
		_, viewer := g.account("viewer", "Viewer")

		secret := write("config", map[string]any{"token": viewer})
		if secret == nil || !strings.Contains(strings.Join(secret.Warnings, "\n"), "cannot read service accounts") {
			t.Errorf("no warning: %+v", secret)
		}

		_, err := bao.Logical().Read("grafana/creds/dashboards")
		if err == nil || !strings.Contains(err.Error(), "HTTP 403") {
			t.Errorf("got %v, want an error that mentions HTTP 403", err)
		}
	})

	t.Run("info and metrics need no token", func(t *testing.T) {
		for path, want := range map[string]string{"info": "deadbeef", "metrics": "openbao_grafana_issue_total"} {
			resp, err := http.Get(bao.Address() + "/v1/grafana/" + path)
			if err != nil {
				t.Fatal(err)
			}

			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), want) {
				t.Errorf("%s: HTTP %d: %s", path, resp.StatusCode, body)
			}
		}
	})
}

// TestLifetimeLimit uses a Grafana that refuses tokens without an expiry.
func TestLifetimeLimit(t *testing.T) {
	g := grafana{
		T: t, url: strings.TrimRight(requireEnv(t, "GRAFANA_LIMITED_URL"), "/"), password: requireEnv(t, "GRAFANA_ADMIN_PASSWORD"),
		tokenSeconds: 240,
	}
	bao := startBao(t).Logical()
	accountID, parent := g.account("limited", "Admin")

	config := map[string]any{"url": g.url, "token": parent, "parent_identity": "limited", "parent_token_name": "limited-token"}
	if _, err := bao.Write("grafana/config", config); err != nil {
		t.Fatal(err)
	}

	if _, err := bao.Write("grafana/config/rotate-root", nil); err == nil || !strings.Contains(err.Error(), "set or lower parent_ttl") {
		t.Fatalf("got %v, want a hint about parent_ttl", err)
	}

	// The parent has four minutes to live, so the schedule must replace it
	// after two, not after an hour.
	schedule := map[string]any{"rotation_period": "1h", "parent_ttl": "12h"}
	if _, err := bao.Write("grafana/config", schedule); err != nil {
		t.Fatal(err)
	}

	if _, err := bao.Write("grafana/role/r", map[string]any{"basic_role": "Viewer", "ttl": "15m"}); err != nil {
		t.Fatal(err)
	}

	eventually(t, 230*time.Second, "the schedule replaced the parent", func() bool {
		secret, err := bao.Read("grafana/config")

		return err == nil && secret.Data["parent_token_name"] != "limited-token"
	})

	if !g.works(parent) {
		t.Error("the old parent has no grace period")
	}

	secret, err := bao.Read("grafana/creds/r")
	if err != nil || !g.works(secret.Data["token"].(string)) {
		t.Fatalf("the new parent cannot issue: %v", err)
	}

	if _, err := bao.Write("grafana/config/rotate-root", nil); err != nil {
		t.Fatal(err)
	}

	if names := g.tokenNames(accountID); len(names) != 1 || g.works(parent) {
		t.Errorf("tokens left: %v", names)
	}
}
