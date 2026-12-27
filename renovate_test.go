package grafanasecrets

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

type renovateCustomManager struct {
	CustomType             string   `json:"customType"`
	ManagerFilePatterns    []string `json:"managerFilePatterns"`
	MatchStrings           []string `json:"matchStrings"`
	ExtractVersionTemplate string   `json:"extractVersionTemplate"`
	ExtractVersion         string   `json:"extractVersion"`
}

type renovatePin struct {
	depName          string
	datasource       string
	currentValue     string
	extractedVersion string
	versioning       string
}

type renovateDepKey struct {
	depName    string
	datasource string
}

func TestRenovateCustomManagersCoverJustfileAndCI(t *testing.T) {
	configBytes, err := os.ReadFile("renovate.json")
	if err != nil {
		t.Fatalf("read renovate.json: %v", err)
	}

	var parsed struct {
		CustomManagers []renovateCustomManager `json:"customManagers"`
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
		if extractRe.SubexpIndex("version") < 0 {
			t.Fatalf("manager %d extractVersionTemplate %q lacks version group", idx, manager.ExtractVersionTemplate)
		}
	}

	extractPins := func(t *testing.T, path, body string) []renovatePin {
		t.Helper()

		var matched []renovatePin
		for idx, manager := range parsed.CustomManagers {
			applies := false
			for _, fp := range manager.ManagerFilePatterns {
				if len(fp) < 2 || fp[0] != '/' || fp[len(fp)-1] != '/' {
					t.Fatalf("file pattern %q is not /regex/", fp)
				}
				if toRE2(fp[1 : len(fp)-1]).MatchString(path) {
					applies = true
					break
				}
			}
			if !applies {
				continue
			}

			extractRe := toRE2(manager.ExtractVersionTemplate)
			verExtractIdx := extractRe.SubexpIndex("version")

			for _, expr := range manager.MatchStrings {
				re := toRE2(expr)
				dsIdx := re.SubexpIndex("datasource")
				depIdx := re.SubexpIndex("depName")
				curIdx := re.SubexpIndex("currentValue")
				verIdx := re.SubexpIndex("versioning")
				if dsIdx < 0 || depIdx < 0 || curIdx < 0 {
					t.Fatalf("matchString %q in %s missing required capture group", expr, path)
				}
				for _, m := range re.FindAllStringSubmatch(body, -1) {
					var versioning string
					if verIdx >= 0 {
						versioning = m[verIdx]
					}
					currentValue := m[curIdx]
					extractSub := extractRe.FindStringSubmatch(currentValue)
					if extractSub == nil {
						t.Fatalf("manager %d extractVersionTemplate %q did not match %q in %s",
							idx, manager.ExtractVersionTemplate, currentValue, path)
					}
					matched = append(matched, renovatePin{
						depName:          m[depIdx],
						datasource:       m[dsIdx],
						currentValue:     currentValue,
						extractedVersion: extractSub[verExtractIdx],
						versioning:       versioning,
					})
				}
			}
		}
		return matched
	}

	t.Run("live_files", func(t *testing.T) {
		wantByFile := []struct {
			path string
			deps []renovateDepKey
		}{
			{
				path: "justfile",
				deps: []renovateDepKey{
					{depName: "golangci/golangci-lint", datasource: "github-releases"},
					{depName: "golang.org/x/tools", datasource: "go"},
					{depName: "golang.org/x/vuln", datasource: "go"},
					{depName: "openbao/openbao", datasource: "github-releases"},
					{depName: "grafana/grafana", datasource: "docker"},
				},
			},
			{
				path: ".github/workflows/ci.yml",
				deps: []renovateDepKey{
					{depName: "openbao/openbao", datasource: "github-releases"},
				},
			},
		}

		openbaoByFile := make(map[string]renovatePin, 2)

		for _, fileSpec := range wantByFile {
			bodyBytes, readErr := os.ReadFile(fileSpec.path)
			if readErr != nil {
				t.Fatalf("read %s: %v", fileSpec.path, readErr)
			}
			body := string(bodyBytes)

			var annotationCount int
			for _, line := range strings.Split(body, "\n") {
				if strings.Contains(line, "# renovate:") {
					annotationCount++
				}
			}

			matched := extractPins(t, fileSpec.path, body)
			if len(matched) != annotationCount {
				t.Fatalf("%s: matched %d entries, found %d renovate comments", fileSpec.path, len(matched), annotationCount)
			}

			gotDeps := make([]renovateDepKey, 0, len(matched))
			for _, m := range matched {
				if m.currentValue == "" {
					t.Errorf("%s: dep %s (%s) has empty currentValue", fileSpec.path, m.depName, m.datasource)
				}
				if m.extractedVersion == "" {
					t.Errorf("%s: dep %s (%s) has empty extracted version from %q",
						fileSpec.path, m.depName, m.datasource, m.currentValue)
				}
				gotDeps = append(gotDeps, renovateDepKey{
					depName:    m.depName,
					datasource: m.datasource,
				})
				if m.depName == "openbao/openbao" {
					openbaoByFile[fileSpec.path] = m
				}
			}

			compareDeps := func(a, b renovateDepKey) int {
				if a.depName != b.depName {
					return strings.Compare(a.depName, b.depName)
				}
				return strings.Compare(a.datasource, b.datasource)
			}
			wantDeps := slices.Clone(fileSpec.deps)
			slices.SortFunc(gotDeps, compareDeps)
			slices.SortFunc(wantDeps, compareDeps)
			if !slices.Equal(gotDeps, wantDeps) {
				t.Fatalf("%s: matched deps %+v, want %+v", fileSpec.path, gotDeps, wantDeps)
			}
		}

		if openbaoByFile["justfile"] != openbaoByFile[".github/workflows/ci.yml"] {
			t.Fatalf("openbao pins differ between justfile (%+v) and ci.yml (%+v)",
				openbaoByFile["justfile"], openbaoByFile[".github/workflows/ci.yml"])
		}
	})

	t.Run("synthetic_fixtures", func(t *testing.T) {
		cases := []struct {
			name string
			path string
			body string
			want []renovatePin
		}{
			{
				name: "justfile_pins_and_extract_template",
				path: "justfile",
				body: strings.Join([]string{
					"# renovate: datasource=github-releases depName=example/cli",
					`cli_version := "1.2.3"`,
					"",
					"# renovate: datasource=docker depName=example/server versioning=semver\r",
					`server_version := "v4.5.6"`,
				}, "\n"),
				want: []renovatePin{
					{
						depName:          "example/cli",
						datasource:       "github-releases",
						currentValue:     "1.2.3",
						extractedVersion: "1.2.3",
					},
					{
						depName:          "example/server",
						datasource:       "docker",
						currentValue:     "v4.5.6",
						extractedVersion: "4.5.6",
						versioning:       "semver",
					},
				},
			},
			{
				name: "ci_yml_matrix_formats",
				path: ".github/workflows/ci.yml",
				body: strings.Join([]string{
					"    strategy:",
					"      matrix:",
					"        tool_version:",
					"          # renovate: datasource=github-releases depName=example/single",
					"          - '1.2.3'",
					"          # renovate: datasource=github-releases depName=example/double versioning=semver\r",
					`          - "v2.0.1"`,
					"          # renovate: datasource=go depName=example.com/bare",
					"          - 0.9.4",
				}, "\n"),
				want: []renovatePin{
					{
						depName:          "example/single",
						datasource:       "github-releases",
						currentValue:     "1.2.3",
						extractedVersion: "1.2.3",
					},
					{
						depName:          "example/double",
						datasource:       "github-releases",
						currentValue:     "v2.0.1",
						extractedVersion: "2.0.1",
						versioning:       "semver",
					},
					{
						depName:          "example.com/bare",
						datasource:       "go",
						currentValue:     "0.9.4",
						extractedVersion: "0.9.4",
					},
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := extractPins(t, tc.path, tc.body)
				if !slices.Equal(got, tc.want) {
					t.Fatalf("extractPins(%s) = %+v, want %+v", tc.path, got, tc.want)
				}
			})
		}
	})
}
