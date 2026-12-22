package grafanasecrets

import (
	"net/http"
	"strconv"

	"github.com/prometheus/client_golang/prometheus"
)

const metricPrefix = "openbao_grafana_"

// metrics has its own registry, so that mounts sharing one plugin process do
// not mix. Labels never hold names: the metrics path needs no login.
type metrics struct {
	registry *prometheus.Registry
	issue    *prometheus.CounterVec
	revoke   *prometheus.CounterVec
	cleanup  *prometheus.CounterVec
	rotate   *prometheus.CounterVec
	requests *prometheus.CounterVec
	overdue  prometheus.Gauge
}

func newMetrics(version, commit string) *metrics {
	counter := func(name, help string, labels ...string) *prometheus.CounterVec {
		return prometheus.NewCounterVec(prometheus.CounterOpts{Name: metricPrefix + name, Help: help}, labels)
	}

	m := &metrics{
		registry: prometheus.NewRegistry(),
		issue:    counter("issue_total", "Credentials requested, by result.", "type", "outcome"),
		revoke:   counter("revoke_total", "Revocations attempted, by result.", "type", "outcome"),
		cleanup:  counter("cleanup_total", "Cleanups attempted by the periodic task, by result.", "type", "outcome"),
		rotate:   counter("rotate_total", "Parent token rotations, by result.", "outcome"),
		requests: counter("upstream_requests_total", "Calls to Grafana, by status class.", "operation", "status"),
		overdue: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: metricPrefix + "cleanup_overdue",
			Help: "Cleanups that were due and still not done after the last periodic run.",
		}),
	}

	build := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: metricPrefix + "build_info",
		Help: "Always 1. The labels describe the build.",
	}, []string{"version", "revision"})
	build.WithLabelValues(version, commit).Set(1)

	m.registry.MustRegister(m.issue, m.revoke, m.cleanup, m.rotate, m.requests, m.overdue, build)

	return m
}

func (m *metrics) upstream(operation string, status int) {
	class := "error"

	switch {
	case status == http.StatusTooManyRequests:
		class = "429"
	case status != 0:
		class = strconv.Itoa(status/100) + "xx"
	}

	m.requests.WithLabelValues(operation, class).Inc()
}

func outcome(err error) string {
	switch {
	case err == nil:
		return "success"
	case statusOf(err) == http.StatusTooManyRequests:
		return "rate_limited"
	default:
		return "error"
	}
}
