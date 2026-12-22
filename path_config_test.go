package grafanasecrets

import (
	"net/http"
	"strings"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func TestConfigRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		data map[string]any
		want string
	}{
		"no url":            {map[string]any{"token": "x"}, "url is required"},
		"no token":          {map[string]any{"url": "https://grafana.example.com"}, "token is required"},
		"unknown mode":      {map[string]any{"mode": "oss", "token": "x"}, "mode must be"},
		"unknown field":     {map[string]any{"tokn": "x"}, "unknown field: tokn"},
		"url with a user":   {map[string]any{"url": "https://someone@grafana.example.com", "token": "x"}, "must not hold a user"},
		"other scheme":      {map[string]any{"url": "ftp://grafana.example.com", "token": "x"}, "http or https"},
		"region in grafana": {map[string]any{"url": "https://grafana.example.com", "token": "x", "region": "r"}, "only for cloud mode"},
		"bad ca":            {map[string]any{"url": "https://grafana.example.com", "token": "x", "ca_cert": "x"}, "ca_cert"},
		"old tls":           {map[string]any{"url": "https://grafana.example.com", "token": "x", "tls_min_version": "1.1"}, "tls_min_version"},
	} {
		t.Run(name, func(t *testing.T) { newMount(t).refuse("config", tc.data, tc.want) })
	}
}

func TestConfigMergesAndHidesTheToken(t *testing.T) {
	m := newMount(t)
	resp := m.write("config", map[string]any{
		"url": m.fake.URL + "/", "token": parentValue + "\n", "parent_identity": "broker", "parent_token_name": "first",
	})

	if len(resp.Warnings) != 1 || !strings.Contains(resp.Warnings[0], "plain http") {
		t.Errorf("warnings: %v", resp.Warnings)
	}

	m.write("config", map[string]any{"parent_token_name": "second"})

	data := m.do(logical.ReadOperation, "config", nil).Data
	if data["url"] != m.fake.URL || data["parent_identity"] != "broker" || data["parent_token_name"] != "second" ||
		data["mode"] != "grafana" || data["tls_min_version"] != "1.3" || data["token_set"] != true {
		t.Errorf("config: %v", data)
	}

	for key, value := range data {
		if text, ok := value.(string); ok && strings.Contains(text, parentValue) {
			t.Errorf("%s holds the token", key)
		}
	}

	m.write("config", map[string]any{"token": parentValue})

	if got := m.do(logical.ReadOperation, "config", nil).Data["parent_identity"]; got != "" {
		t.Errorf("a new token kept the old parent_identity %v", got)
	}
}

func TestConfigKeepsTheTokenAtItsAddress(t *testing.T) {
	m := newMount(t).grafana()
	m.refuse("config", map[string]any{"url": "https://attacker.example.com", "verify_connection": false}, "needs token")
	m.refuse("config", map[string]any{"mode": "cloud"}, "cannot change")
}

func TestVerifyConnection(t *testing.T) {
	m := newMount(t)
	data := map[string]any{"url": m.fake.URL, "token": "wrong"}
	m.refuse("config", data, "HTTP 401")

	data["verify_connection"] = false
	m.write("config", data)

	m = newMount(t)
	m.fake.status["GET identity"] = http.StatusForbidden
	resp := m.write("config", map[string]any{"url": m.fake.URL, "token": parentValue})

	if !strings.Contains(strings.Join(resp.Warnings, "\n"), "cannot read service accounts") {
		t.Errorf("warnings: %v", resp.Warnings)
	}

	m = newMount(t)
	resp = m.write("config", map[string]any{"mode": "cloud", "token": parentValue})

	if !strings.Contains(strings.Join(resp.Warnings, "\n"), "region is not set") {
		t.Errorf("warnings: %v", resp.Warnings)
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	m := newMount(t)
	m.fake.status["GET identity"] = http.StatusFound
	m.refuse("config", map[string]any{"url": m.fake.URL, "token": parentValue}, "https://elsewhere.example.com/")

	if m.fake.callCount() != 1 {
		t.Errorf("%d calls", m.fake.callCount())
	}
}
