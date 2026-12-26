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
	registry          *prometheus.Registry
	issue             *prometheus.CounterVec
	revoke            *prometheus.CounterVec
	cleanup           *prometheus.CounterVec
	rotate            *prometheus.CounterVec
	requests          *prometheus.CounterVec
	overdue           prometheus.Gauge
	retirementOverdue prometheus.Gauge
	// These have no labels. They are vectors so that they can be absent.
	rotationDue  *prometheus.GaugeVec
	parentExpiry *prometheus.GaugeVec
	usable       *prometheus.GaugeVec
}

func newMetrics(version, commit string) *metrics {
	counter := func(name, help string, labels ...string) *prometheus.CounterVec {
		return prometheus.NewCounterVec(prometheus.CounterOpts{Name: metricPrefix + name, Help: help}, labels)
	}

	gauge := func(name, help string) *prometheus.GaugeVec {
		return prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: metricPrefix + name, Help: help}, nil)
	}

	m := &metrics{
		registry: prometheus.NewRegistry(),
		issue:    counter("issue_total", "Credentials requested, by result.", "type", "outcome"),
		revoke:   counter("revoke_total", "Revocations attempted, by result.", "type", "outcome"),
		cleanup:  counter("cleanup_total", "Overdue cleanups handled, by result.", "type", "outcome"),
		rotate:   counter("rotate_total", "Parent token rotations, by result.", "outcome"),
		requests: counter("upstream_requests_total", "Calls to Grafana, by status class.", "operation", "status"),
		overdue: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: metricPrefix + "cleanup_overdue",
			Help: "Overdue cleanups still tracked after the last run or dismissal.",
		}),
		retirementOverdue: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: metricPrefix + "parent_retirement_overdue",
			Help: "Whether an old parent token was still due for deletion after the last cleanup run, 1 or 0.",
		}),
		rotationDue:  gauge("parent_rotation_due_timestamp_seconds", "When the parent token is due to be replaced. Absent without rotation_period."),
		usable:       gauge("parent_usable", "Whether Grafana accepted the parent token at the last check, 1 or 0. Absent until the first check."),
		parentExpiry: gauge("parent_expiry_timestamp_seconds", "When the parent token expires. Absent if it does not, or if that is not known."),
	}

	build := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: metricPrefix + "build_info",
		Help: "Always 1. The labels describe the build.",
	}, []string{"version", "revision"})
	build.WithLabelValues(version, commit).Set(1)

	m.registry.MustRegister(m.issue, m.revoke, m.cleanup, m.rotate, m.requests, m.overdue, m.retirementOverdue, m.usable, m.rotationDue, m.parentExpiry, build)

	return m
}

// parent sets the gauges about the parent token. cfg may be nil.
func (m *metrics) parent(cfg *config) {
	m.rotationDue.Reset()
	m.parentExpiry.Reset()

	if cfg == nil {
		return
	}

	if due, ok := cfg.rotationDue(); ok {
		m.rotationDue.WithLabelValues().Set(float64(due.Unix()))
	}

	if cfg.ParentExpiresAt != 0 {
		m.parentExpiry.WithLabelValues().Set(float64(cfg.ParentExpiresAt))
	}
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
