package grafanasecrets

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// mount is a mounted engine beside a fake Grafana.
type mount struct {
	*testing.T

	b       *backend
	fake    *fakeGrafana
	storage *flakyStorage
	logs    *bytes.Buffer
	clock   time.Time
}

// flakyStorage can refuse writes, as a standby does, or after a number of them.
type flakyStorage struct {
	logical.InmemStorage

	refusePut func(key string) error
}

func (s *flakyStorage) Put(ctx context.Context, entry *logical.StorageEntry) error {
	if s.refusePut != nil {
		if err := s.refusePut(entry.Key); err != nil {
			return err
		}
	}

	return s.InmemStorage.Put(ctx, entry)
}

func newMount(t *testing.T) *mount {
	t.Helper()

	m := &mount{
		T: t, fake: newFake(t), storage: &flakyStorage{}, logs: &bytes.Buffer{},
		clock: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC),
	}

	m.b = newBackend("1.2.3", "abc123")
	m.b.now = func() time.Time { return m.clock }
	m.fake.now = m.b.now
	m.b.retryWait = time.Millisecond
	m.b.teamWait = 5 * time.Millisecond
	m.b.healthInterval = 0

	err := m.b.Setup(t.Context(), &logical.BackendConfig{
		Logger:      hclog.New(&hclog.LoggerOptions{Output: m.logs, Level: hclog.Trace}),
		System:      &logical.StaticSystemView{DefaultLeaseTTLVal: time.Hour, MaxLeaseTTLVal: 100 * time.Hour},
		StorageView: m.storage,
	})
	if err != nil {
		t.Fatal(err)
	}

	return m
}

func (m *mount) try(op logical.Operation, path string, data map[string]any) (*logical.Response, error) {
	m.Helper()

	return m.b.HandleRequest(m.Context(), &logical.Request{
		Operation: op, Path: path, Data: data, Storage: m.storage,
	})
}

func (m *mount) do(op logical.Operation, path string, data map[string]any) *logical.Response {
	m.Helper()

	resp, err := m.try(op, path, data)
	if err != nil {
		m.Fatalf("%s %s: %v", op, path, err)
	}

	return resp
}

func (m *mount) write(path string, data map[string]any) *logical.Response {
	m.Helper()

	return m.do(logical.UpdateOperation, path, data)
}

// refuse runs a write that must fail with a 400 that mentions want.
func (m *mount) refuse(path string, data map[string]any, want string) {
	m.Helper()

	_, err := m.try(logical.UpdateOperation, path, data)

	var coded logical.HTTPCodedError
	if !errors.As(err, &coded) || coded.Code() != http.StatusBadRequest || !strings.Contains(err.Error(), want) {
		m.Fatalf("write %s %v: got %v, want a 400 that mentions %q", path, data, err, want)
	}
}

func (m *mount) issue(role string) *logical.Response {
	m.Helper()

	return m.do(logical.ReadOperation, "creds/"+role, nil)
}

func (m *mount) revoke(lease *logical.Response) (*logical.Response, error) {
	return m.b.HandleRequest(m.Context(), &logical.Request{
		Operation: logical.RevokeOperation, Secret: lease.Secret, Storage: m.storage,
	})
}

func (m *mount) periodic() {
	m.Helper()

	if err := m.b.periodic(m.Context(), &logical.Request{Storage: m.storage}); err != nil {
		m.Fatal(err)
	}
}

func (m *mount) records() []string {
	m.Helper()

	names, err := m.storage.List(m.Context(), cleanupPrefix)
	if err != nil {
		m.Fatal(err)
	}

	return names
}

func (m *mount) wantRecords(n int) {
	m.Helper()

	if got := m.records(); len(got) != n {
		m.Fatalf("cleanup records: got %v, want %d", got, n)
	}
}

func (m *mount) wantNames(place string, want ...string) {
	m.Helper()

	if got := m.fake.names(place); !slices.Equal(got, want) {
		m.Fatalf("%q holds %v, want %v", place, got, want)
	}
}

func (m *mount) grafana() *mount {
	m.Helper()
	m.write("config", map[string]any{"url": m.fake.URL, "token": parentValue})

	return m
}

func (m *mount) cloud() *mount {
	m.Helper()
	m.write("config", map[string]any{"mode": "cloud", "url": m.fake.URL, "token": parentValue, "region": "example-region"})

	return m
}

const place = "region/example-region"

const stackRealm = `[{"type":"stack","identifier":"123456"}]`

func TestInfoAndMetrics(t *testing.T) {
	m := newMount(t).grafana()
	m.write("role/secret-role-name", map[string]any{"basic_role": "Viewer"})
	m.issue("secret-role-name")

	if got := m.do(logical.ReadOperation, "info", nil).Data["build_version"]; got != "1.2.3" {
		t.Errorf("build_version: %v", got)
	}

	body := string(m.do(logical.ReadOperation, "metrics", nil).Data[logical.HTTPRawBody].([]byte))
	for _, want := range []string{
		`openbao_grafana_issue_total{outcome="success",type="service_account_token"} 1`,
		`openbao_grafana_upstream_requests_total{operation="create_account",status="2xx"} 1`,
		`openbao_grafana_build_info{revision="abc123",version="1.2.3"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %s", want)
		}
	}

	if strings.Contains(body, "secret-role-name") {
		t.Error("metrics name a role")
	}
}
