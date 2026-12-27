package grafanasecrets

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestRenovateCustomManagersCoverJustfileAndCI(t *testing.T) {
	configBytes, err := os.ReadFile("renovate.json")
	if err != nil {
		t.Fatalf("read renovate.json: %v", err)
	}

	var parsed struct {
		CustomManagers []struct {
			CustomType             string   `json:"customType"`
			ManagerFilePatterns    []string `json:"managerFilePatterns"`
			MatchStrings           []string `json:"matchStrings"`
			ExtractVersionTemplate string   `json:"extractVersionTemplate"`
			ExtractVersion         string   `json:"extractVersion"`
		} `json:"customManagers"`
	}
	if err := json.Unmarshal(configBytes, &parsed); err != nil {
		t.Fatalf("unmarshal renovate.json: %v", err)
	}
	if len(parsed.CustomManagers) == 0 {
		t.Fatal("renovate.json defines no customManagers")
	}

	toRE2 := func(pattern string) *regexp.Regexp {
		t.Helper()
		re, compileErr := regexp.Compile(strings.ReplaceAll(pattern, "(?<", "(?P<"))
		if compileErr != nil {
			t.Fatalf("compile pattern %q: %v", pattern, compileErr)
		}
		return re
	}

	for idx, manager := range parsed.CustomManagers {
		if manager.CustomType != "regex" {
			t.Fatalf("manager %d has customType %q, expected regex", idx, manager.CustomType)
		}
		if manager.ExtractVersion != "" {
			t.Fatalf("manager %d sets unsupported extractVersion field %q", idx, manager.ExtractVersion)
		}
		if manager.ExtractVersionTemplate == "" {
			t.Fatalf("manager %d missing extractVersionTemplate", idx)
		}
		extractRe := toRE2(manager.ExtractVersionTemplate)
		verGroup := extractRe.SubexpIndex("version")
		if verGroup < 0 {
			t.Fatalf("manager %d extractVersionTemplate %q lacks version group", idx, manager.ExtractVersionTemplate)
		}
		for _, tc := range []struct {
			input string
			want  string
		}{
			{input: "v2.7.3", want: "2.7.3"},
			{input: "13.4.1", want: "13.4.1"},
		} {
			sub := extractRe.FindStringSubmatch(tc.input)
			if sub == nil || sub[verGroup] != tc.want {
				t.Fatalf("manager %d extractVersionTemplate(%q) = %v, want %q", idx, tc.input, sub, tc.want)
			}
		}
	}

	type pin struct {
		depName      string
		datasource   string
		currentValue string
		versioning   string
	}

	wantByFile := []struct {
		path string
		pins []pin
	}{
		{
			path: "justfile",
			pins: []pin{
				{depName: "golangci/golangci-lint", datasource: "github-releases", currentValue: "2.15.0"},
				{depName: "golang.org/x/tools", datasource: "go", currentValue: "0.53.0"},
				{depName: "golang.org/x/vuln", datasource: "go", currentValue: "1.10.0"},
				{depName: "openbao/openbao", datasource: "github-releases", currentValue: "2.7.3"},
				{depName: "grafana/grafana", datasource: "docker", currentValue: "13.4.1"},
			},
		},
		{
			path: ".github/workflows/ci.yml",
			pins: []pin{
				{depName: "openbao/openbao", datasource: "github-releases", currentValue: "2.7.3"},
			},
		},
	}

	openbaoByFile := make(map[string]pin, 2)

	for _, fileSpec := range wantByFile {
		bodyBytes, err := os.ReadFile(fileSpec.path)
		if err != nil {
			t.Fatalf("read %s: %v", fileSpec.path, err)
		}
		body := string(bodyBytes)

		var annotationCount int
		for _, line := range strings.Split(body, "\n") {
			if strings.Contains(line, "# renovate:") {
				annotationCount++
			}
		}

		var matched []pin
		for _, manager := range parsed.CustomManagers {
			applies := false
			for _, fp := range manager.ManagerFilePatterns {
				if len(fp) < 2 || fp[0] != '/' || fp[len(fp)-1] != '/' {
					t.Fatalf("file pattern %q is not /regex/", fp)
				}
				if toRE2(fp[1 : len(fp)-1]).MatchString(fileSpec.path) {
					applies = true
					break
				}
			}
			if !applies {
				continue
			}

			for _, expr := range manager.MatchStrings {
				re := toRE2(expr)
				dsIdx := re.SubexpIndex("datasource")
				depIdx := re.SubexpIndex("depName")
				curIdx := re.SubexpIndex("currentValue")
				verIdx := re.SubexpIndex("versioning")
				if dsIdx < 0 || depIdx < 0 || curIdx < 0 {
					t.Fatalf("matchString %q in %s missing required capture group", expr, fileSpec.path)
				}
				for _, m := range re.FindAllStringSubmatch(body, -1) {
					var versioning string
					if verIdx >= 0 {
						versioning = m[verIdx]
					}
					matched = append(matched, pin{
						depName:      m[depIdx],
						datasource:   m[dsIdx],
						currentValue: m[curIdx],
						versioning:   versioning,
					})
				}
			}
		}

		if len(matched) != annotationCount {
			t.Fatalf("%s: matched %d entries, found %d renovate comments", fileSpec.path, len(matched), annotationCount)
		}
		if len(matched) != len(fileSpec.pins) {
			t.Fatalf("%s: matched %+v, want %+v", fileSpec.path, matched, fileSpec.pins)
		}
		for i, want := range fileSpec.pins {
			if matched[i] != want {
				t.Errorf("%s[%d] = %+v, want %+v", fileSpec.path, i, matched[i], want)
			}
			if matched[i].depName == "openbao/openbao" {
				openbaoByFile[fileSpec.path] = matched[i]
			}
		}
	}

	if openbaoByFile["justfile"] != openbaoByFile[".github/workflows/ci.yml"] {
		t.Fatalf("openbao pins differ between justfile (%+v) and ci.yml (%+v)",
			openbaoByFile["justfile"], openbaoByFile[".github/workflows/ci.yml"])
	}
}
