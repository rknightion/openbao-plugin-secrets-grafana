package grafanasecrets

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// The dashboard and the alert rules must not name a metric that is gone, and the
// docs must name every metric.
func TestShippedFilesMatchTheMetrics(t *testing.T) {
	descriptions := make(chan *prometheus.Desc, 100)
	newMetrics("1.2.3", "abc123").registry.Describe(descriptions)
	close(descriptions)

	metric := regexp.MustCompile(metricPrefix + "[a-z_]+")
	known := map[string]bool{}

	for description := range descriptions {
		known[metric.FindString(description.String())] = true
	}

	read := func(name string) string {
		t.Helper()

		content, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}

		return string(content)
	}

	dashboard := read("dashboard.json")
	if !json.Valid([]byte(dashboard)) {
		t.Error("dashboard.json is not JSON")
	}

	for name, content := range map[string]string{"dashboard.json": dashboard, "alerts.yaml": read("alerts.yaml")} {
		used := metric.FindAllString(content, -1)
		if len(used) == 0 {
			t.Errorf("%s uses no metric", name)
		}

		for _, found := range used {
			if !known[found] {
				t.Errorf("%s uses %s, which does not exist", name, found)
			}
		}
	}

	docs := read("docs/reference/metrics.md")
	for name := range known {
		if !strings.Contains(docs, "`"+name+"`") {
			t.Errorf("docs/reference/metrics.md does not describe %s", name)
		}
	}
}
