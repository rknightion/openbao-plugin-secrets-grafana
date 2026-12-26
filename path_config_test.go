package grafanasecrets

import (
	"crypto/tls"
	"encoding/pem"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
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
		"short period":      {map[string]any{"url": "https://grafana.example.com", "token": "x", "rotation_period": "59m"}, "rotation_period must be 0 or at least one hour"},
		"short parent ttl":  {map[string]any{"url": "https://grafana.example.com", "token": "x", "parent_ttl": "59m"}, "parent_ttl must be 0 or at least one hour"},
		"no time to retry":  {map[string]any{"url": "https://grafana.example.com", "token": "x", "rotation_period": "2h", "parent_ttl": "3h"}, "at least twice"},
		"nothing to rotate": {map[string]any{"url": "https://grafana.example.com", "token": "x", "rotation_period": "2h"}, "needs parent_identity"},
		"no region":         {map[string]any{"mode": "cloud", "token": "x", "rotation_period": "2h", "parent_identity": "a", "parent_token_name": "b"}, "needs region"},
		"old tls":           {map[string]any{"url": "https://grafana.example.com", "token": "x", "tls_min_version": "1.1"}, "tls_min_version"},
	} {
		t.Run(name, func(t *testing.T) { newMount(t).refuse("config", tc.data, tc.want) })
	}
}

func TestConfigMergesAndHidesTheToken(t *testing.T) {
	m := newMount(t)
	m.fake.seed("", "broker", &fakeToken{ID: "1", Name: "first"}, &fakeToken{ID: "2", Name: "second"})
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

func TestReplaceScheduledParent(t *testing.T) {
	m, _ := rotatable(t, modeGrafana)
	m.write("config", map[string]any{"rotation_period": "24h"})
	m.fake.seed("", "replacement", &fakeToken{ID: "3", Name: "new", Value: "replacement-value"})

	m.refuse("config", map[string]any{"token": "replacement-value"},
		"Include both in this write or set rotation_period=0 to turn the schedule off")

	m.write("config", map[string]any{
		"token": "replacement-value", "parent_identity": "replacement", "parent_token_name": "new",
	})
	data := m.do(logical.ReadOperation, "config", nil).Data
	if data["rotation_period"] != int64(86400) || data["parent_identity"] != "replacement" || data["parent_token_name"] != "new" {
		t.Errorf("config with schedule retained: %v", data)
	}

	m.write("config", map[string]any{"token": parentValue, "rotation_period": 0})
	data = m.do(logical.ReadOperation, "config", nil).Data
	if data["rotation_period"] != int64(0) || data["parent_identity"] != "" || data["parent_token_name"] != "" || data["token_set"] != true {
		t.Errorf("config with schedule off: %v", data)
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
	resp = m.write("config", map[string]any{"mode": "cloud", "url": m.fake.URL, "token": parentValue})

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

func TestTLS(t *testing.T) {
	for name, tc := range map[string]struct {
		newest  uint16
		config  map[string]any
		refused string
	}{
		"private CA not given": {tls.VersionTLS13, nil, "certificate signed by unknown authority"},
		"private CA":           {tls.VersionTLS13, map[string]any{"ca_cert": ""}, ""},
		"1.2 not allowed":      {tls.VersionTLS12, map[string]any{"ca_cert": ""}, "protocol version not supported"},
		"1.2 allowed":          {tls.VersionTLS12, map[string]any{"ca_cert": "", "tls_min_version": "1.2"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMount(t)
			server := httptest.NewUnstartedServer(m.fake.Config.Handler)
			server.TLS = &tls.Config{MaxVersion: tc.newest} //nolint:gosec // an old server is the point
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.StartTLS()
			t.Cleanup(server.Close)

			data := map[string]any{"url": server.URL, "token": parentValue}
			maps.Copy(data, tc.config)

			if _, ok := data["ca_cert"]; ok {
				data["ca_cert"] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
			}

			if tc.refused != "" {
				m.refuse("config", data, tc.refused)

				return
			}

			m.write("config", data)
			m.write("role/r", map[string]any{"basic_role": "Viewer"})
			m.do(logical.ReadOperation, "creds/r", nil)
		})
	}
}
