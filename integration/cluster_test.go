//go:build integration

package integration

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/openbao/openbao/api/v2"
)

// node is one OpenBao server of a cluster.
type node struct {
	*api.Client
	address string
}

// state is "active", "standby" or "down".
func (n node) state() string {
	health, err := n.Sys().Health()

	switch {
	case err != nil || health.Sealed || !health.Initialized:
		return "down"
	case health.Standby:
		return "standby"
	default:
		return "active"
	}
}

// Keep parallel fixtures from picking the same address while Bao is starting.
var fixtureAddresses sync.Map

func freeAddress(t *testing.T) string {
	t.Helper()

	for {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}

		address := listener.Addr().String()
		_, taken := fixtureAddresses.LoadOrStore(address, struct{}{})
		_ = listener.Close()

		if !taken {
			t.Cleanup(func() { fixtureAddresses.Delete(address) })

			return address
		}
	}
}

// startNode starts a server with Raft storage. It joins leader, if one is given.
func startNode(t *testing.T, dir, leader string) node {
	t.Helper()

	address, peer := freeAddress(t), freeAddress(t)
	data := t.TempDir()
	config := filepath.Join(data, "server.hcl")

	join := ""
	if leader != "" {
		join = fmt.Sprintf("retry_join { leader_api_addr = %q }", "http://"+leader)
	}

	text := fmt.Sprintf(`
api_addr         = "http://%[1]s"
cluster_addr     = "https://%[2]s"
plugin_directory = %[3]q
storage "raft" {
  path    = %[4]q
  node_id = %[1]q
  %[5]s
}
listener "tcp" {
  address         = %[1]q
  cluster_address = %[2]q
  tls_disable     = true
}
`, address, peer, dir, data, join)

	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}

	logs, err := os.Create(filepath.Join(data, "server.log"))
	if err != nil {
		t.Fatal(err)
	}

	server := exec.Command(requireEnv(t, "BAO_BIN"), "server", "-config="+config)
	server.Stdout, server.Stderr = logs, logs
	// The plugin's process has to stop with the server.
	server.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := server.Start(); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		_ = syscall.Kill(-server.Process.Pid, syscall.SIGKILL)
		_ = server.Wait()

		if content, err := os.ReadFile(logs.Name()); err == nil && t.Failed() {
			t.Logf("%s:\n%s", address, content)
		}
	})

	clientConfig := api.DefaultConfig()
	clientConfig.Address, clientConfig.MaxRetries = "http://"+address, 0

	client, err := api.NewClient(clientConfig)
	if err != nil {
		t.Fatal(err)
	}

	eventually(t, 30*time.Second, "the server answers", func() bool {
		_, err := client.Sys().InitStatus()

		return err == nil
	})

	return node{Client: client, address: address}
}

// startCluster returns three servers with the plugin mounted.
func startCluster(t *testing.T) []node {
	t.Helper()

	dir := t.TempDir()
	checksum := buildPlugin(t, dir)
	first := startNode(t, dir, "")

	keys, err := first.Sys().Init(&api.InitRequest{SecretShares: 1, SecretThreshold: 1})
	if err != nil {
		t.Fatal(err)
	}

	nodes := []node{first, startNode(t, dir, first.address), startNode(t, dir, first.address)}
	for _, n := range nodes {
		n.SetToken(keys.RootToken)
		eventually(t, time.Minute, "the server is unsealed", func() bool {
			if n.state() == "down" {
				_, _ = n.Sys().Unseal(keys.Keys[0])
			}

			return n.state() != "down"
		})
	}

	// A new server gets its vote only after some seconds.
	eventually(t, time.Minute, "all servers can vote", func() bool {
		raft, err := first.Logical().Read("sys/storage/raft/configuration")

		return err == nil && raft != nil && strings.Count(fmt.Sprint(raft.Data), "voter:true") == len(nodes)
	})

	mountPlugin(t, first.Client, checksum)

	for _, n := range nodes {
		eventually(t, 30*time.Second, "the server has the mount", func() bool {
			info, err := n.Logical().Read("grafana/info")

			return err == nil && info != nil
		})
	}

	return nodes
}

// TestCluster uses the engine through standbys, and across a change of leader.
func TestCluster(t *testing.T) {
	t.Parallel()

	// TestPlugin shares this Grafana, but does not use cluster accounts or roles.
	g := grafana{T: t, url: strings.TrimRight(requireEnv(t, "GRAFANA_URL"), "/"), password: requireEnv(t, "GRAFANA_ADMIN_PASSWORD")}
	brokerID, parent := g.account("cluster-broker", "Admin")
	nodes := startCluster(t)

	find := func(state string) node {
		t.Helper()

		var found node

		eventually(t, time.Minute, "a server is "+state, func() bool {
			for _, n := range nodes {
				if n.state() == state {
					found = n

					return true
				}
			}

			return false
		})

		return found
	}
	write := func(n node, path string, data map[string]any) *api.Secret {
		t.Helper()

		secret, err := n.Logical().Write("grafana/"+path, data)
		if err != nil {
			t.Fatal(err)
		}

		return secret
	}
	issue := func(n node) *api.Secret {
		t.Helper()

		var lease *api.Secret

		// A standby sees a change a moment after the active server.
		eventually(t, 10*time.Second, "issued", func() bool {
			var err error

			lease, err = n.Logical().Read("grafana/creds/viewer")
			if err != nil {
				t.Log(err)
			}

			return err == nil && lease != nil
		})

		if !g.works(lease.Data["token"].(string)) {
			t.Error("the token does not work")
		}

		return lease
	}
	revoke := func(n node, lease *api.Secret) {
		t.Helper()

		if err := n.Sys().RevokeWithOptions(&api.RevokeOptions{LeaseID: lease.LeaseID, Sync: true}); err != nil {
			t.Error(err)
		}

		if g.works(lease.Data["token"].(string)) {
			t.Error("the token works after its lease was revoked")
		}
	}

	write(find("standby"), "config", map[string]any{
		"url": g.url, "token": parent, "parent_identity": "cluster-broker", "parent_token_name": "cluster-broker-token",
	})
	write(find("standby"), "role/viewer", map[string]any{"basic_role": "Viewer", "ttl": "10m"})

	for i, n := range nodes {
		revoke(nodes[(i+1)%len(nodes)], issue(n))
	}

	rotated := write(find("standby"), "config/rotate-root", nil)
	if names := g.tokenNames(brokerID); len(names) != 1 || names[0] != rotated.Data["parent_token_name"] {
		t.Errorf("tokens after rotating: %v", names)
	}

	old := find("active")
	lease := issue(old)

	if err := old.Sys().StepDown(); err != nil {
		t.Fatal(err)
	}

	eventually(t, time.Minute, "another server is active", func() bool {
		for _, n := range nodes {
			if n != old && n.state() == "active" {
				return true
			}
		}

		return false
	})

	revoke(find("active"), lease)

	for _, n := range nodes {
		revoke(find("active"), issue(n))
	}

	// A failed revocation, seen and repaired through a standby.
	lease = issue(find("active"))
	_, viewer := g.account("cluster-viewer", "Viewer")
	write(find("active"), "config", map[string]any{"token": viewer})

	if err := find("active").Sys().RevokeWithOptions(&api.RevokeOptions{LeaseID: lease.LeaseID, Sync: true}); err == nil {
		t.Error("revoked with a parent that may not")
	}

	list, err := find("standby").Logical().List("grafana/cleanup")
	if err != nil || list == nil {
		t.Fatalf("listing: %v, %v", list, err)
	}

	info, _ := list.Data["key_info"].(map[string]any)
	if details, _ := info[lease.Data["token_name"].(string)].(map[string]any); !strings.Contains(fmt.Sprint(details["last_error"]), "HTTP 403") {
		t.Errorf("details: %v", list.Data)
	}

	_, admin := g.account("cluster-repair", "Admin")
	write(find("active"), "config", map[string]any{"token": admin})
	write(find("standby"), "cleanup/retry", nil)

	if g.accountExists(lease.Data["token_name"].(string)) {
		t.Error("the account is still there after a retry")
	}
}
