package grafanasecrets

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

type publishStep struct {
	name string
	id   string
	cond string
	uses string
	run  string
}

func readPublishSteps(t *testing.T, yamlText string) []publishStep {
	t.Helper()

	lines := strings.Split(yamlText, "\n")
	inPublishJob := false
	inStepsBlock := false
	inMultilineRun := false
	runColumn := 0

	var result []publishStep
	var active *publishStep

	commit := func() {
		if active != nil {
			result = append(result, *active)
			active = nil
		}
		inMultilineRun = false
		runColumn = 0
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		indent := len(line) - len(strings.TrimLeft(line, " "))

		if !inPublishJob {
			if indent == 2 && trimmed == "publish:" {
				inPublishJob = true
			}
			continue
		}

		if inMultilineRun {
			if trimmed == "" || indent >= runColumn {
				active.run += strings.TrimPrefix(line, strings.Repeat(" ", runColumn)) + "\n"
				continue
			}
			inMultilineRun = false
		}

		if trimmed != "" && !strings.HasPrefix(trimmed, "#") && indent <= 2 {
			break
		}

		if !inStepsBlock {
			if indent == 4 && trimmed == "steps:" {
				inStepsBlock = true
			}
			continue
		}

		if trimmed != "" && !strings.HasPrefix(trimmed, "#") && indent <= 4 {
			break
		}

		if indent == 6 && strings.HasPrefix(trimmed, "- ") {
			commit()
			active = &publishStep{}
			applyStepField(active, strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
			continue
		}

		if active == nil || trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		if indent == 8 {
			if trimmed == "run: |" {
				inMultilineRun = true
				runColumn = 10
				continue
			}
			applyStepField(active, trimmed)
		}
	}

	commit()
	return result
}

func applyStepField(step *publishStep, entry string) {
	switch {
	case strings.HasPrefix(entry, "name:"):
		step.name = strings.TrimSpace(strings.TrimPrefix(entry, "name:"))
	case strings.HasPrefix(entry, "id:"):
		step.id = strings.TrimSpace(strings.TrimPrefix(entry, "id:"))
	case strings.HasPrefix(entry, "if:"):
		step.cond = strings.TrimSpace(strings.TrimPrefix(entry, "if:"))
	case strings.HasPrefix(entry, "uses:"):
		step.uses = strings.TrimSpace(strings.TrimPrefix(entry, "uses:"))
	case strings.HasPrefix(entry, "run:"):
		step.run += strings.TrimSpace(strings.TrimPrefix(entry, "run:")) + "\n"
	}
}

func findStep(steps []publishStep, name string) (int, publishStep, bool) {
	for i, step := range steps {
		if step.name == name {
			return i, step, true
		}
	}
	return -1, publishStep{}, false
}

func TestPublishWorkflowOverwriteGuard(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join(".github", "workflows", "publish.yml"))
	if err != nil {
		t.Fatalf("read publish.yml: %v", err)
	}

	steps := readPublishSteps(t, string(raw))
	if len(steps) == 0 {
		t.Fatal("publish.yml has no steps in publish job")
	}

	guardIdx, guardStep, ok := findStep(steps, "Check existing release and image artifacts")
	if !ok {
		t.Fatal("publish.yml publish job must define 'Check existing release and image artifacts' step")
	}
	if guardStep.id != "guard" {
		t.Fatalf("guard step id = %q, want %q", guardStep.id, "guard")
	}
	if strings.TrimSpace(guardStep.run) == "" {
		t.Fatal("guard step must define a run script")
	}

	loginIdx := -1
	for i, step := range steps {
		if strings.HasPrefix(step.uses, "docker/login-action@") {
			loginIdx = i
			break
		}
	}
	if loginIdx < 0 || guardIdx <= loginIdx {
		t.Fatalf("guard step (index %d) must run after docker/login-action (index %d)", guardIdx, loginIdx)
	}

	pushIdx, pushStep, ok := findStep(steps, "Build and push image")
	if !ok {
		t.Fatal("publish.yml missing 'Build and push image' step")
	}
	if guardIdx >= pushIdx {
		t.Fatalf("guard step (index %d) must run before 'Build and push image' (index %d)", guardIdx, pushIdx)
	}
	if pushStep.cond != "steps.guard.outputs.publish_image == 'true'" {
		t.Fatalf("Build and push image if = %q, want publish_image guard", pushStep.cond)
	}

	indexIdx, indexStep, ok := findStep(steps, "Tag the image index with the arm64 variant")
	if !ok {
		t.Fatal("publish.yml missing 'Tag the image index with the arm64 variant' step")
	}
	if indexIdx <= pushIdx {
		t.Fatalf("Tag step (index %d) must run after push step (index %d)", indexIdx, pushIdx)
	}
	if indexStep.cond != "steps.guard.outputs.publish_image == 'true'" {
		t.Fatalf("Tag step if = %q, want publish_image guard", indexStep.cond)
	}

	verifyIdx, verifyStep, ok := findStep(steps, "Verify pushed image matches checksums.txt")
	if !ok {
		t.Fatal("publish.yml missing 'Verify pushed image matches checksums.txt' step")
	}
	if verifyStep.cond != "" {
		t.Fatalf("Verify step must run unconditionally to validate existing GHCR images during partial recovery; got if = %q", verifyStep.cond)
	}

	imgAttestIdx, imgAttestStep, ok := findStep(steps, "Attest image build provenance")
	if !ok {
		t.Fatal("publish.yml missing 'Attest image build provenance' step")
	}
	if !strings.Contains(imgAttestStep.cond, "steps.guard.outputs.publish_image == 'true'") {
		t.Fatalf("Attest image build provenance must gate on publish_image; got if = %q", imgAttestStep.cond)
	}

	binAttestIdx, binAttestStep, ok := findStep(steps, "Attest binary build provenance")
	if !ok {
		t.Fatal("publish.yml missing 'Attest binary build provenance' step")
	}
	if !strings.Contains(binAttestStep.cond, "steps.guard.outputs.upload_assets == 'true'") {
		t.Fatalf("Attest binary build provenance must gate on upload_assets; got if = %q", binAttestStep.cond)
	}
	if verifyIdx >= imgAttestIdx || verifyIdx >= binAttestIdx {
		t.Fatalf("Verify step (index %d) must run before attestations (image=%d, binary=%d)", verifyIdx, imgAttestIdx, binAttestIdx)
	}

	uploadIdx, uploadStep, ok := findStep(steps, "Attach binaries, licence files and checksums to the release")
	if !ok {
		t.Fatal("publish.yml missing release upload step")
	}
	if uploadIdx <= verifyIdx {
		t.Fatalf("upload step (index %d) must run after verify step (index %d)", uploadIdx, verifyIdx)
	}
	if uploadStep.cond != "steps.guard.outputs.upload_assets == 'true'" {
		t.Fatalf("upload step if = %q, want upload_assets guard", uploadStep.cond)
	}
	if strings.Contains(uploadStep.run, "--clobber") {
		t.Fatal("release upload step must not pass --clobber")
	}
	if !strings.Contains(uploadStep.run, "gh release upload") {
		t.Fatal("release upload step must invoke gh release upload")
	}

	autoRC, err := os.ReadFile(filepath.Join(".github", "workflows", "auto-rc.yml"))
	if err != nil {
		t.Fatalf("read auto-rc.yml: %v", err)
	}
	for _, want := range []string{
		"uses: ./.github/workflows/publish.yml",
		"contents: write",
		"packages: write",
		"id-token: write",
		"attestations: write",
	} {
		if !strings.Contains(string(autoRC), want) {
			t.Fatalf("auto-rc.yml missing %q", want)
		}
	}

	allAssets := []string{
		"openbao-plugin-secrets-grafana_linux_amd64",
		"openbao-plugin-secrets-grafana_linux_arm64",
		"checksums.txt",
		"LICENSE",
		"NOTICE",
	}

	cases := []struct {
		name              string
		tag               string
		isDraft           bool
		existingAssets    map[string]string
		ghViewExit        int
		ghViewErr         string
		dockerInspectExit int
		dockerInspectErr  string
		wantGuardErr      bool
		wantPublishImage  string
		wantUploadAssets  string
		wantUploaded      []string
	}{
		{
			name:              "fresh stable release publishes image and all assets",
			tag:               "v0.5.0",
			isDraft:           false,
			dockerInspectExit: 1,
			dockerInspectErr:  "ERROR: ghcr.io/rknightion/openbao-plugin-secrets-grafana:v0.5.0: not found",
			wantPublishImage:  "true",
			wantUploadAssets:  "true",
			wantUploaded:      allAssets,
		},
		{
			name:              "fresh auto-rc prerelease publishes image and all assets",
			tag:               "v0.5.0-rc.1",
			isDraft:           false,
			dockerInspectExit: 1,
			dockerInspectErr:  "ERROR: ghcr.io/rknightion/openbao-plugin-secrets-grafana:v0.5.0-rc.1: not found",
			wantPublishImage:  "true",
			wantUploadAssets:  "true",
			wantUploaded:      allAssets,
		},
		{
			name:              "already published stable release is refused",
			tag:               "v0.5.0",
			isDraft:           false,
			existingAssets:    syntheticAssetContents(allAssets),
			dockerInspectExit: 0,
			wantGuardErr:      true,
		},
		{
			name:              "already published RC release is refused",
			tag:               "v0.5.0-rc.1",
			isDraft:           false,
			existingAssets:    syntheticAssetContents(allAssets),
			dockerInspectExit: 0,
			wantGuardErr:      true,
		},
		{
			name:              "partial recovery with existing GHCR tag and zero release assets",
			tag:               "v0.5.0",
			isDraft:           false,
			dockerInspectExit: 0,
			wantPublishImage:  "false",
			wantUploadAssets:  "true",
			wantUploaded:      allAssets,
		},
		{
			name:    "partial recovery with existing GHCR tag and subset of matching release assets",
			tag:     "v0.5.0",
			isDraft: false,
			existingAssets: syntheticAssetContents([]string{
				"openbao-plugin-secrets-grafana_linux_amd64",
				"openbao-plugin-secrets-grafana_linux_arm64",
			}),
			dockerInspectExit: 0,
			wantPublishImage:  "false",
			wantUploadAssets:  "true",
			wantUploaded:      []string{"checksums.txt", "LICENSE", "NOTICE"},
		},
		{
			name:              "partial recovery with all matching release assets and missing GHCR tag",
			tag:               "v0.5.0",
			isDraft:           false,
			existingAssets:    syntheticAssetContents(allAssets),
			dockerInspectExit: 1,
			dockerInspectErr:  "ERROR: failed to resolve source metadata: manifest unknown",
			wantPublishImage:  "true",
			wantUploadAssets:  "false",
		},
		{
			name:    "partial recovery fails when existing release asset differs from build",
			tag:     "v0.5.0",
			isDraft: false,
			existingAssets: map[string]string{
				"checksums.txt": "different-content\n",
			},
			dockerInspectExit: 1,
			dockerInspectErr:  "ERROR: not found",
			wantGuardErr:      true,
		},
		{
			name:              "draft release with no artifacts is allowed",
			tag:               "v0.5.0",
			isDraft:           true,
			dockerInspectExit: 1,
			dockerInspectErr:  "ERROR: not found",
			wantPublishImage:  "true",
			wantUploadAssets:  "true",
			wantUploaded:      allAssets,
		},
		{
			name:              "draft release with existing GHCR tag and all assets is refused",
			tag:               "v0.5.0",
			isDraft:           true,
			existingAssets:    syntheticAssetContents(allAssets),
			dockerInspectExit: 0,
			wantGuardErr:      true,
		},
		{
			name:              "transient registry error fails closed",
			tag:               "v0.5.0",
			isDraft:           false,
			dockerInspectExit: 1,
			dockerInspectErr:  "ERROR: unexpected status 503 Service Unavailable",
			wantGuardErr:      true,
		},
		{
			name:              "missing GitHub release fails closed",
			tag:               "v0.5.0",
			ghViewExit:        1,
			ghViewErr:         "release not found",
			dockerInspectExit: 1,
			dockerInspectErr:  "ERROR: not found",
			wantGuardErr:      true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tmp := t.TempDir()
			distDir := filepath.Join(tmp, "dist")
			if err := os.MkdirAll(distDir, 0o755); err != nil {
				t.Fatalf("mkdir dist: %v", err)
			}
			for name, body := range syntheticAssetContents(allAssets) {
				if err := os.WriteFile(filepath.Join(distDir, name), []byte(body), 0o600); err != nil {
					t.Fatalf("write dist/%s: %v", name, err)
				}
			}

			releaseDir := filepath.Join(tmp, "release-assets")
			if err := os.MkdirAll(releaseDir, 0o755); err != nil {
				t.Fatalf("mkdir release-assets: %v", err)
			}
			type releaseAsset struct {
				Name string `json:"name"`
			}
			assetsJSON := make([]releaseAsset, 0, len(tc.existingAssets))
			for name, body := range tc.existingAssets {
				if err := os.WriteFile(filepath.Join(releaseDir, name), []byte(body), 0o600); err != nil {
					t.Fatalf("write release asset %s: %v", name, err)
				}
				assetsJSON = append(assetsJSON, releaseAsset{Name: name})
			}
			viewPayload, err := json.Marshal(struct {
				IsDraft bool           `json:"isDraft"`
				Assets  []releaseAsset `json:"assets"`
			}{
				IsDraft: tc.isDraft,
				Assets:  assetsJSON,
			})
			if err != nil {
				t.Fatalf("marshal view payload: %v", err)
			}

			fakeBin := filepath.Join(tmp, "bin")
			if err := os.MkdirAll(fakeBin, 0o755); err != nil {
				t.Fatalf("mkdir fake bin: %v", err)
			}
			writeStubBinaries(t, fakeBin)

			uploadedLog := filepath.Join(tmp, "uploaded.log")
			ghOutput := filepath.Join(tmp, "github_output")
			if err := os.WriteFile(ghOutput, nil, 0o600); err != nil {
				t.Fatalf("touch github_output: %v", err)
			}
			runnerTemp := filepath.Join(tmp, "runner_temp")
			if err := os.MkdirAll(runnerTemp, 0o755); err != nil {
				t.Fatalf("mkdir runner_temp: %v", err)
			}

			baseEnv := append(os.Environ(),
				"PATH="+fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"GITHUB_OUTPUT="+ghOutput,
				"RUNNER_TEMP="+runnerTemp,
				"GH_TOKEN=example-test-token",
				"REPO=rknightion/openbao-plugin-secrets-grafana",
				"IMAGE=ghcr.io/rknightion/openbao-plugin-secrets-grafana",
				"RELEASE_TAG="+tc.tag,
				"FAKE_RELEASE_ASSETS_DIR="+releaseDir,
				"FAKE_UPLOADED_LOG="+uploadedLog,
				"FAKE_GH_VIEW_EXIT="+strconv.Itoa(tc.ghViewExit),
				"FAKE_GH_VIEW_JSON="+string(viewPayload),
				"FAKE_GH_VIEW_STDERR="+tc.ghViewErr,
				"FAKE_DOCKER_INSPECT_EXIT="+strconv.Itoa(tc.dockerInspectExit),
				"FAKE_DOCKER_INSPECT_STDERR="+tc.dockerInspectErr,
			)

			guardCmd := exec.CommandContext(t.Context(), "bash", "-c", guardStep.run)
			guardCmd.Dir = tmp
			guardCmd.Env = baseEnv
			guardOut, err := guardCmd.CombinedOutput()
			if tc.wantGuardErr {
				if err == nil {
					t.Fatalf("expected guard step to fail, but it succeeded; output:\n%s", guardOut)
				}
				return
			}
			if err != nil {
				t.Fatalf("guard step failed unexpectedly: %v\noutput:\n%s", err, guardOut)
			}

			outputs := loadGitHubOutput(t, ghOutput)
			if outputs["publish_image"] != tc.wantPublishImage {
				t.Fatalf("publish_image = %q, want %q (output:\n%s)", outputs["publish_image"], tc.wantPublishImage, guardOut)
			}
			if outputs["upload_assets"] != tc.wantUploadAssets {
				t.Fatalf("upload_assets = %q, want %q (output:\n%s)", outputs["upload_assets"], tc.wantUploadAssets, guardOut)
			}

			if outputs["upload_assets"] == "true" {
				uploadCmd := exec.CommandContext(t.Context(), "bash", "-c", uploadStep.run)
				uploadCmd.Dir = tmp
				uploadCmd.Env = append(baseEnv, "MISSING_ASSETS="+outputs["missing_assets"])
				uploadOut, err := uploadCmd.CombinedOutput()
				if err != nil {
					t.Fatalf("upload step failed: %v\noutput:\n%s", err, uploadOut)
				}
				rawUploaded, err := os.ReadFile(uploadedLog)
				if err != nil {
					t.Fatalf("read uploaded log: %v", err)
				}
				gotUploaded := strings.Fields(string(rawUploaded))
				if strings.Join(gotUploaded, ",") != strings.Join(tc.wantUploaded, ",") {
					t.Fatalf("uploaded assets = %v, want %v", gotUploaded, tc.wantUploaded)
				}
			}
		})
	}
}

func syntheticAssetContents(names []string) map[string]string {
	contents := make(map[string]string, len(names))
	for _, name := range names {
		contents[name] = "synthetic-content-for-" + name + "\n"
	}
	return contents
}

func loadGitHubOutput(t *testing.T, path string) map[string]string {
	t.Helper()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read github output: %v", err)
	}
	out := make(map[string]string)
	for line := range strings.SplitSeq(string(raw), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			out[k] = v
		}
	}
	return out
}

func writeStubBinaries(t *testing.T, dir string) {
	t.Helper()

	ghScript := `#!/usr/bin/env bash
set -euo pipefail
sub1="${1:-}"
sub2="${2:-}"
shift 2 || true
if [ "$sub1" != "release" ]; then
  echo "unexpected gh command: $sub1 $sub2" >&2
  exit 2
fi
case "$sub2" in
  view)
    if [ "${FAKE_GH_VIEW_EXIT:-0}" -ne 0 ]; then
      printf '%s\n' "${FAKE_GH_VIEW_STDERR:-}" >&2
      exit "${FAKE_GH_VIEW_EXIT}"
    fi
    printf '%s\n' "${FAKE_GH_VIEW_JSON}"
    ;;
  download)
    pattern=""
    output=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --pattern) pattern="$2"; shift 2 ;;
        --output) output="$2"; shift 2 ;;
        --repo) shift 2 ;;
        *) shift ;;
      esac
    done
    cp "${FAKE_RELEASE_ASSETS_DIR}/${pattern}" "$output"
    ;;
  upload)
    shift # tag
    files=()
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --clobber)
          echo "refused --clobber in test fake" >&2
          exit 99
          ;;
        --repo) shift 2 ;;
        *) files+=("$1"); shift ;;
      esac
    done
    for f in "${files[@]}"; do
      base="$(basename "$f")"
      if [ -e "${FAKE_RELEASE_ASSETS_DIR}/${base}" ]; then
        echo "asset ${base} already exists" >&2
        exit 98
      fi
      cp "$f" "${FAKE_RELEASE_ASSETS_DIR}/${base}"
      printf '%s\n' "$base" >> "${FAKE_UPLOADED_LOG}"
    done
    ;;
  *)
    echo "unexpected gh release subcommand: $sub2" >&2
    exit 2
    ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "gh"), []byte(ghScript), 0o755); err != nil {
		t.Fatalf("write fake gh: %v", err)
	}

	dockerScript := `#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = "buildx" ] && [ "${2:-}" = "imagetools" ] && [ "${3:-}" = "inspect" ]; then
  if [ "${FAKE_DOCKER_INSPECT_EXIT:-0}" -ne 0 ]; then
    printf '%s\n' "${FAKE_DOCKER_INSPECT_STDERR:-}" >&2
    exit "${FAKE_DOCKER_INSPECT_EXIT}"
  fi
  printf '{}\n'
  exit 0
fi
echo "unexpected docker command: $*" >&2
exit 2
`
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(dockerScript), 0o755); err != nil {
		t.Fatalf("write fake docker: %v", err)
	}
}
