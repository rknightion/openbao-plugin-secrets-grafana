// Package grafanasecrets is an OpenBao secrets engine that issues short-lived
// Grafana service account tokens and Grafana Cloud access policy tokens.
package grafanasecrets

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const backendHelp = `
The Grafana secrets engine issues short-lived credentials for Grafana. In
"grafana" mode it issues service account tokens for one Grafana organisation,
self-managed or Cloud. In "cloud" mode it also issues Grafana Cloud access
policy tokens. Ending the lease deletes the credential in Grafana.
`

type backend struct {
	*framework.Backend

	version string
	commit  string
	metrics *metrics

	// configMu covers every change to the stored config. Reads take no lock.
	configMu sync.Mutex
	// rotateAfter holds back a scheduled rotation after a failed one. configMu
	// covers it.
	rotateAfter time.Time

	// cleanMu serialises cleanup runs and manual dismissals.
	cleanMu  sync.Mutex
	attempts attempts

	health health

	transportMu  sync.Mutex
	transport    *http.Transport
	transportTLS tlsSettings

	// Replaced in tests.
	now       func() time.Time
	retryWait time.Duration
	teamWait  time.Duration
	// healthInterval is the time between checks of the parent. 0 is never.
	healthInterval time.Duration
}

// NewFactory returns the factory that OpenBao calls for each mount.
func NewFactory(version, commit string) logical.Factory {
	return func(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
		b := newBackend(version, commit)
		if err := b.Setup(ctx, conf); err != nil {
			return nil, err
		}

		return b, nil
	}
}

func newBackend(version, commit string) *backend {
	b := &backend{
		version:        version,
		commit:         commit,
		metrics:        newMetrics(version, commit),
		now:            time.Now,
		retryWait:      time.Second,
		teamWait:       teamWait,
		healthInterval: healthInterval,
		attempts:       attempts{byName: map[string]attempt{}},
	}

	b.Backend = &framework.Backend{
		Help:           backendHelp,
		BackendType:    logical.TypeLogical,
		RunningVersion: runningVersion(version),
		PathsSpecial: &logical.Paths{
			Unauthenticated: []string{pathInfoPattern, pathMetricsPattern},
			SealWrapStorage: []string{configKey},
		},
		Paths: []*framework.Path{
			b.pathConfig(),
			b.pathConfigCheck(),
			b.pathRotateRoot(),
			b.pathRoleList(),
			b.pathRole(),
			b.pathCreds(),
			b.pathCredsKV(),
			b.pathCleanupList(),
			b.pathCleanupRetry(),
			b.pathCleanupDismiss(),
			b.pathInfo(),
			b.pathMetrics(),
		},
		Secrets: []*framework.Secret{
			b.secretToken(),
		},
		PeriodicFunc: b.periodic,
	}

	return b
}

// runningVersion gives OpenBao the semantic version it expects, or nothing for
// a development build.
func runningVersion(version string) string {
	if version == "" || version == "dev" {
		return ""
	}

	return "v" + version
}
