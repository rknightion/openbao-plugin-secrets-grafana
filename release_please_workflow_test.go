package grafanasecrets

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleasePleaseWorkflowConcurrency(t *testing.T) {
	t.Parallel()

	f, err := os.Open(filepath.Join(".github", "workflows", "release-please.yml"))
	if err != nil {
		t.Fatalf("open release-please.yml: %v", err)
	}
	defer func() { _ = f.Close() }()

	settings := map[string]string{}
	foundBlock := false
	insideBlock := false

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		rawLine := scanner.Text()
		stripped := strings.TrimSpace(rawLine)
		if stripped == "" || strings.HasPrefix(stripped, "#") {
			continue
		}

		leadingSpaces := len(rawLine) - len(strings.TrimLeft(rawLine, " "))
		if leadingSpaces == 0 {
			insideBlock = stripped == "concurrency:"
			if insideBlock {
				foundBlock = true
			}
			continue
		}

		if !insideBlock {
			continue
		}

		parts := strings.SplitN(stripped, ":", 2)
		if len(parts) != 2 {
			continue
		}
		field := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])
		if commentPos := strings.Index(value, "#"); commentPos >= 0 {
			value = strings.TrimSpace(value[:commentPos])
		}
		value = strings.Trim(value, `"'`)
		settings[field] = value
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan release-please.yml: %v", err)
	}

	if !foundBlock {
		t.Fatal("release-please.yml does not define a workflow-level concurrency block")
	}
	if got := settings["group"]; got != "release-please" {
		t.Fatalf("workflow concurrency group = %q, want %q", got, "release-please")
	}
	if got := settings["cancel-in-progress"]; got != "false" {
		t.Fatalf("workflow concurrency cancel-in-progress = %q, want %q", got, "false")
	}
}
