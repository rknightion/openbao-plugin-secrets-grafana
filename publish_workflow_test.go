package grafanasecrets

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	env  map[string]string
	with map[string]string
}

func readPublishSteps(t *testing.T, yamlText string) []publishStep {
	t.Helper()
	return readJobSteps(t, yamlText, "publish")
}

func readJobSteps(t *testing.T, yamlText, jobKey string) []publishStep {
	t.Helper()

	lines := strings.Split(yamlText, "\n")
	inTargetJob := false
	inStepsBlock := false
	inMultilineRun := false
	runColumn := 0
	activeMap := ""
	header := jobKey + ":"

	var result []publishStep
	var active *publishStep

	commit := func() {
		if active != nil {
			result = append(result, *active)
			active = nil
		}
		inMultilineRun = false
		runColumn = 0
		activeMap = ""
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		indent := len(line) - len(strings.TrimLeft(line, " "))

		if !inTargetJob {
			if indent == 2 && trimmed == header {
				inTargetJob = true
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
			active = &publishStep{
				env:  make(map[string]string),
				with: make(map[string]string),
			}
			applyStepField(active, strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
			continue
		}

		if active == nil || trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		if indent == 8 {
			activeMap = ""
			switch trimmed {
			case "run: |":
				inMultilineRun = true
				runColumn = 10
			case "env:":
				activeMap = "env"
			case "with:":
				activeMap = "with"
			default:
				applyStepField(active, trimmed)
			}
			continue
		}

		if indent == 10 && activeMap != "" {
			if k, v, ok := strings.Cut(trimmed, ":"); ok {
				k = strings.TrimSpace(k)
				v = strings.TrimSpace(v)
				switch activeMap {
				case "env":
					active.env[k] = v
				case "with":
					active.with[k] = v
				}
			}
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
	if verifyStep.id != "verify" {
		t.Fatalf("Verify step id = %q, want %q", verifyStep.id, "verify")
	}
	if verifyStep.cond != "" {
		t.Fatalf("Verify step must run unconditionally to validate existing GHCR images during partial recovery; got if = %q", verifyStep.cond)
	}
	const wantVerifyDigestExpr = "${{ steps.index.outputs.digest || steps.guard.outputs.image_digest }}"
	if verifyStep.env["IMAGE_DIGEST"] != wantVerifyDigestExpr {
		t.Fatalf("Verify step IMAGE_DIGEST = %q, want %q", verifyStep.env["IMAGE_DIGEST"], wantVerifyDigestExpr)
	}

	provIdx, _, ok := findStep(steps, "Check provenance would name the built commit")
	if !ok {
		t.Fatal("publish.yml missing 'Check provenance would name the built commit' step")
	}

	imgAttestIdx, imgAttestStep, ok := findStep(steps, "Attest image build provenance")
	if !ok {
		t.Fatal("publish.yml missing 'Attest image build provenance' step")
	}
	if imgAttestStep.cond != "steps.provenance.outputs.attest == 'true'" {
		t.Fatalf("Attest image build provenance if = %q, want %q (must run during partial recovery when publish_image=false)", imgAttestStep.cond, "steps.provenance.outputs.attest == 'true'")
	}
	if imgAttestStep.with["subject-digest"] != "${{ steps.verify.outputs.digest }}" {
		t.Fatalf("Attest image build provenance subject-digest = %q, want verified digest output", imgAttestStep.with["subject-digest"])
	}
	if imgAttestStep.with["push-to-registry"] != "true" {
		t.Fatalf("Attest image build provenance push-to-registry = %q, want %q", imgAttestStep.with["push-to-registry"], "true")
	}
	if provIdx >= imgAttestIdx {
		t.Fatalf("Provenance check (index %d) must run before image attestation (index %d)", provIdx, imgAttestIdx)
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

	const syntheticIndexManifest = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}` + "\n"
	syntheticManifestSum := sha256.Sum256([]byte(syntheticIndexManifest))
	syntheticManifestDigest := "sha256:" + hex.EncodeToString(syntheticManifestSum[:])

	cases := []struct {
		name              string
		tag               string
		isDraft           bool
		existingAssets    map[string]string
		ghViewExit        int
		ghViewErr         string
		dockerInspectExit int
		dockerInspectBody string
		dockerInspectErr  string
		wantGuardErr      bool
		wantPublishImage  string
		wantImageDigest   string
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
			dockerInspectBody: syntheticIndexManifest,
			wantGuardErr:      true,
		},
		{
			name:              "already published RC release is refused",
			tag:               "v0.5.0-rc.1",
			isDraft:           false,
			existingAssets:    syntheticAssetContents(allAssets),
			dockerInspectExit: 0,
			dockerInspectBody: syntheticIndexManifest,
			wantGuardErr:      true,
		},
		{
			name:              "partial recovery with existing GHCR tag and zero release assets recovers image digest and provenance",
			tag:               "v0.5.0",
			isDraft:           false,
			dockerInspectExit: 0,
			dockerInspectBody: syntheticIndexManifest,
			wantPublishImage:  "false",
			wantImageDigest:   syntheticManifestDigest,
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
			dockerInspectBody: syntheticIndexManifest,
			wantPublishImage:  "false",
			wantImageDigest:   syntheticManifestDigest,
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
			name:              "partial recovery fails closed when existing GHCR manifest inspect returns non-JSON",
			tag:               "v0.5.0",
			isDraft:           false,
			dockerInspectExit: 0,
			dockerInspectBody: "not-a-json-manifest\n",
			wantGuardErr:      true,
		},
		{
			name:              "partial recovery fails closed when existing GHCR manifest inspect returns empty output",
			tag:               "v0.5.0",
			isDraft:           false,
			dockerInspectExit: 0,
			dockerInspectBody: "",
			wantGuardErr:      true,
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
			dockerInspectBody: syntheticIndexManifest,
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
			dockerPullsLog := filepath.Join(tmp, "docker_pulls.log")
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
				"FAKE_IMAGE_BIN_DIR="+distDir,
				"FAKE_DOCKER_PULLS_LOG="+dockerPullsLog,
				"FAKE_GH_VIEW_EXIT="+strconv.Itoa(tc.ghViewExit),
				"FAKE_GH_VIEW_JSON="+string(viewPayload),
				"FAKE_GH_VIEW_STDERR="+tc.ghViewErr,
				"FAKE_DOCKER_INSPECT_EXIT="+strconv.Itoa(tc.dockerInspectExit),
				"FAKE_DOCKER_INSPECT_BODY="+tc.dockerInspectBody,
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
			if outputs["image_digest"] != tc.wantImageDigest {
				t.Fatalf("image_digest = %q, want %q (output:\n%s)", outputs["image_digest"], tc.wantImageDigest, guardOut)
			}
			if outputs["upload_assets"] != tc.wantUploadAssets {
				t.Fatalf("upload_assets = %q, want %q (output:\n%s)", outputs["upload_assets"], tc.wantUploadAssets, guardOut)
			}

			if outputs["publish_image"] == "false" {
				verifyOutput := filepath.Join(tmp, "verify_output")
				if err := os.WriteFile(verifyOutput, nil, 0o600); err != nil {
					t.Fatalf("touch verify_output: %v", err)
				}
				verifyCmd := exec.CommandContext(t.Context(), "bash", "-c", verifyStep.run)
				verifyCmd.Dir = tmp
				verifyCmd.Env = append(baseEnv,
					"GITHUB_OUTPUT="+verifyOutput,
					"IMAGE_DIGEST="+outputs["image_digest"],
					"BUILD_COMMIT=abc123",
					"FAKE_VERSION=openbao-plugin-secrets-grafana "+strings.TrimPrefix(tc.tag, "v")+" (commit abc123)",
				)
				verifyOut, err := verifyCmd.CombinedOutput()
				if err != nil {
					t.Fatalf("verify step failed during partial recovery: %v\noutput:\n%s", err, verifyOut)
				}
				verifyOutputs := loadGitHubOutput(t, verifyOutput)
				if verifyOutputs["digest"] != tc.wantImageDigest {
					t.Fatalf("verify digest output = %q, want %q (output:\n%s)", verifyOutputs["digest"], tc.wantImageDigest, verifyOut)
				}
				rawPulls, err := os.ReadFile(dockerPullsLog)
				if err != nil {
					t.Fatalf("read docker pulls log: %v", err)
				}
				wantPulls := strings.Join([]string{
					"linux/amd64 ghcr.io/rknightion/openbao-plugin-secrets-grafana@" + tc.wantImageDigest,
					"linux/arm64/v8 ghcr.io/rknightion/openbao-plugin-secrets-grafana@" + tc.wantImageDigest,
				}, "\n") + "\n"
				if string(rawPulls) != wantPulls {
					t.Fatalf("docker pulls during partial recovery =\n%s\nwant:\n%s", rawPulls, wantPulls)
				}

				wrongVersion := exec.CommandContext(t.Context(), "bash", "-c", verifyStep.run)
				wrongVersion.Dir = tmp
				wrongVersion.Env = append(verifyCmd.Env, "FAKE_VERSION=openbao-plugin-secrets-grafana dev (commit unknown)")
				if out, err := wrongVersion.CombinedOutput(); err == nil {
					t.Fatalf("verify accepted a development image during recovery:\n%s", out)
				}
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

	t.Run("verify step fails closed when image digest is missing or malformed", func(t *testing.T) {
		t.Parallel()

		for _, badDigest := range []string{"", "sha256:short", "v0.5.0"} {
			tmp := t.TempDir()
			verifyOutput := filepath.Join(tmp, "verify_output")
			if err := os.WriteFile(verifyOutput, nil, 0o600); err != nil {
				t.Fatalf("touch verify_output: %v", err)
			}
			cmd := exec.CommandContext(t.Context(), "bash", "-c", verifyStep.run)
			cmd.Dir = tmp
			cmd.Env = append(os.Environ(),
				"GITHUB_OUTPUT="+verifyOutput,
				"IMAGE=ghcr.io/rknightion/openbao-plugin-secrets-grafana",
				"IMAGE_DIGEST="+badDigest,
			)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("expected verify step to reject IMAGE_DIGEST=%q, but it succeeded:\n%s", badDigest, out)
			}
		}
	})
}

func TestPublishWorkflowBuildRefAndCommitGuard(t *testing.T) {
	t.Parallel()

	content, err := os.ReadFile(filepath.Join(".github", "workflows", "publish.yml"))
	if err != nil {
		t.Fatalf("read publish.yml: %v", err)
	}

	buildSteps := readJobSteps(t, string(content), "build")
	if len(buildSteps) == 0 {
		t.Fatal("build job contains no steps")
	}

	tagPos, tagStep, found := findStep(buildSteps, "Resolve tag")
	if !found {
		t.Fatal("build job must declare a 'Resolve tag' step")
	}
	if tagStep.id != "tag" {
		t.Fatalf("Resolve tag id = %q, expected %q", tagStep.id, "tag")
	}

	checkoutPos := -1
	var checkoutStep publishStep
	for idx, step := range buildSteps {
		if strings.HasPrefix(step.uses, "actions/checkout@") {
			checkoutPos = idx
			checkoutStep = step
			break
		}
	}
	if checkoutPos <= tagPos {
		t.Fatalf("actions/checkout (pos %d) must follow Resolve tag (pos %d)", checkoutPos, tagPos)
	}
	if got, want := checkoutStep.with["ref"], "refs/tags/${{ steps.tag.outputs.tag }}"; got != want {
		t.Fatalf("build checkout ref = %q, want %q", got, want)
	}
	if got := checkoutStep.with["persist-credentials"]; got != "false" {
		t.Fatalf("build checkout persist-credentials = %q, want %q", got, "false")
	}

	metaPos, metaStep, found := findStep(buildSteps, "Resolve build metadata")
	if !found {
		t.Fatal("build job must declare a 'Resolve build metadata' step")
	}
	if metaStep.id != "meta" {
		t.Fatalf("Resolve build metadata id = %q, expected %q", metaStep.id, "meta")
	}
	buildPos, _, found := findStep(buildSteps, "Build binaries")
	if !found {
		t.Fatal("build job must declare a 'Build binaries' step")
	}
	if metaPos <= checkoutPos || metaPos >= buildPos {
		t.Fatalf("Resolve build metadata (pos %d) must sit between checkout (%d) and Build binaries (%d)", metaPos, checkoutPos, buildPos)
	}
	if got, want := metaStep.env["EVENT_NAME"], "${{ github.event_name }}"; got != want {
		t.Fatalf("meta env EVENT_NAME = %q, want %q", got, want)
	}
	if got, want := metaStep.env["EVENT_SHA"], "${{ github.sha }}"; got != want {
		t.Fatalf("meta env EVENT_SHA = %q, want %q", got, want)
	}

	t.Run("accepts only stable and rc semver tags", func(t *testing.T) {
		t.Parallel()

		inputs := []struct {
			label   string
			value   string
			invalid bool
		}{
			{label: "stable", value: "v0.2.0"},
			{label: "large semver", value: "v10.20.30"},
			{label: "rc tag", value: "v0.2.0-rc.1"},
			{label: "double-digit rc", value: "v0.1.4-rc.15"},
			{label: "blank", value: "", invalid: true},
			{label: "no leading v", value: "0.2.0", invalid: true},
			{label: "trailing newline", value: "v0.2.0\n", invalid: true},
			{label: "two lines", value: "v0.2.0\nv0.2.1", invalid: true},
			{label: "carriage return", value: "v0.2.0\r", invalid: true},
			{label: "non-rc prerelease", value: "v0.2.0-beta.1", invalid: true},
			{label: "trailing dots", value: "v0.2.0..", invalid: true},
			{label: "full ref passed as tag", value: "refs/tags/v0.2.0", invalid: true},
			{label: "rc without number", value: "v0.2.0-rc.", invalid: true},
			{label: "rc with extra suffix", value: "v0.2.0-rc.1.extra", invalid: true},
		}

		for _, item := range inputs {
			t.Run(item.label, func(t *testing.T) {
				t.Parallel()

				dir := t.TempDir()
				outPath := filepath.Join(dir, "out")
				if err := os.WriteFile(outPath, nil, 0o600); err != nil {
					t.Fatalf("create output file: %v", err)
				}
				cmd := exec.CommandContext(t.Context(), "bash", "-c", tagStep.run)
				cmd.Dir = dir
				cmd.Env = append(os.Environ(),
					"GITHUB_OUTPUT="+outPath,
					"RELEASE_TAG="+item.value,
				)
				combined, err := cmd.CombinedOutput()
				if item.invalid {
					if err == nil {
						t.Fatalf("Resolve tag unexpectedly accepted %q:\n%s", item.value, combined)
					}
					return
				}
				if err != nil {
					t.Fatalf("Resolve tag rejected %q: %v\n%s", item.value, err, combined)
				}
				outputs := loadGitHubOutput(t, outPath)
				if outputs["tag"] != item.value {
					t.Fatalf("output tag = %q, want %q", outputs["tag"], item.value)
				}
			})
		}
	})

	t.Run("enforces commit match on release events only", func(t *testing.T) {
		t.Parallel()

		workDir := t.TempDir()
		gitExec := func(args ...string) string {
			t.Helper()
			cmdArgs := append([]string{
				"-c", "commit.gpgsign=false",
				"-c", "tag.gpgsign=false",
				"-c", "user.name=CI Test",
				"-c", "user.email=ci-test@example.com",
			}, args...)
			cmd := exec.CommandContext(t.Context(), "git", cmdArgs...)
			cmd.Dir = workDir
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, out)
			}
			return strings.TrimSpace(string(out))
		}

		gitExec("init")
		if err := os.WriteFile(filepath.Join(workDir, "marker.txt"), []byte("v1\n"), 0o600); err != nil {
			t.Fatalf("write marker: %v", err)
		}
		gitExec("add", "marker.txt")
		gitExec("commit", "-m", "commit one")
		taggedSHA := gitExec("rev-parse", "HEAD")

		if err := os.WriteFile(filepath.Join(workDir, "marker.txt"), []byte("v2\n"), 0o600); err != nil {
			t.Fatalf("write marker: %v", err)
		}
		gitExec("add", "marker.txt")
		gitExec("commit", "-m", "commit two")
		otherSHA := gitExec("rev-parse", "HEAD")

		gitExec("checkout", "--detach", taggedSHA)

		scenarios := []struct {
			label       string
			event       string
			sha         string
			tag         string
			expectFail  bool
			wantVersion string
		}{
			{
				label:       "release event with matching commit",
				event:       "release",
				sha:         taggedSHA,
				tag:         "v0.2.0",
				wantVersion: "0.2.0",
			},
			{
				label:      "release event with mismatched commit fails",
				event:      "release",
				sha:        otherSHA,
				tag:        "v0.2.0",
				expectFail: true,
			},
			{
				label:      "release event with missing commit fails",
				event:      "release",
				sha:        "",
				tag:        "v0.2.0",
				expectFail: true,
			},
			{
				label:       "workflow_dispatch permits differing event SHA",
				event:       "workflow_dispatch",
				sha:         otherSHA,
				tag:         "v0.2.0",
				wantVersion: "0.2.0",
			},
			{
				label:       "workflow_run auto-rc permits differing event SHA",
				event:       "workflow_run",
				sha:         otherSHA,
				tag:         "v0.2.0-rc.1",
				wantVersion: "0.2.0-rc.1",
			},
		}

		for _, sc := range scenarios {
			t.Run(sc.label, func(t *testing.T) {
				t.Parallel()

				outPath := filepath.Join(t.TempDir(), "out")
				if err := os.WriteFile(outPath, nil, 0o600); err != nil {
					t.Fatalf("create output file: %v", err)
				}
				cmd := exec.CommandContext(t.Context(), "bash", "-c", metaStep.run)
				cmd.Dir = workDir
				cmd.Env = append(os.Environ(),
					"GITHUB_OUTPUT="+outPath,
					"RELEASE_TAG="+sc.tag,
					"EVENT_NAME="+sc.event,
					"EVENT_SHA="+sc.sha,
				)
				combined, err := cmd.CombinedOutput()
				if sc.expectFail {
					if err == nil {
						t.Fatalf("Resolve build metadata unexpectedly succeeded:\n%s", combined)
					}
					if outputs := loadGitHubOutput(t, outPath); len(outputs) != 0 {
						t.Fatalf("expected no outputs on failure, got %v", outputs)
					}
					return
				}
				if err != nil {
					t.Fatalf("Resolve build metadata failed: %v\n%s", err, combined)
				}
				outputs := loadGitHubOutput(t, outPath)
				if outputs["commit"] != taggedSHA {
					t.Fatalf("output commit = %q, want %q", outputs["commit"], taggedSHA)
				}
				if outputs["version"] != sc.wantVersion {
					t.Fatalf("output version = %q, want %q", outputs["version"], sc.wantVersion)
				}
			})
		}
	})
}

func syntheticAssetContents(names []string) map[string]string {
	baseFiles := []string{
		"openbao-plugin-secrets-grafana_linux_amd64",
		"openbao-plugin-secrets-grafana_linux_arm64",
		"LICENSE",
		"NOTICE",
	}
	all := make(map[string]string, len(baseFiles)+1)
	var checksumLines strings.Builder
	for _, name := range baseFiles {
		body := "synthetic-content-for-" + name + "\n"
		all[name] = body
		sum := sha256.Sum256([]byte(body))
		fmt.Fprintf(&checksumLines, "%s  %s\n", hex.EncodeToString(sum[:]), name)
	}
	all["checksums.txt"] = checksumLines.String()

	contents := make(map[string]string, len(names))
	for _, name := range names {
		if body, ok := all[name]; ok {
			contents[name] = body
		} else {
			contents[name] = "synthetic-content-for-" + name + "\n"
		}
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
case "${1:-}" in
  buildx)
    if [ "${2:-}" = "imagetools" ] && [ "${3:-}" = "inspect" ]; then
      if [ "${FAKE_DOCKER_INSPECT_EXIT:-0}" -ne 0 ]; then
        printf '%s\n' "${FAKE_DOCKER_INSPECT_STDERR:-}" >&2
        exit "${FAKE_DOCKER_INSPECT_EXIT}"
      fi
      printf '%s' "${FAKE_DOCKER_INSPECT_BODY:-}"
      exit 0
    fi
    ;;
  pull)
    platform=""
    ref=""
    shift
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --platform) platform="$2"; shift 2 ;;
        *) ref="$1"; shift ;;
      esac
    done
    printf '%s %s\n' "$platform" "$ref" >> "${FAKE_DOCKER_PULLS_LOG}"
    exit 0
    ;;
  run)
    [[ "$*" == "run --rm --platform linux/amd64 ${IMAGE}@${IMAGE_DIGEST} --version" ]]
    echo "$FAKE_VERSION"
    exit 0
    ;;
  create)
    platform=""
    shift
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --platform) platform="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    printf 'fake-cid-%s\n' "${platform//\//-}"
    exit 0
    ;;
  cp)
    src="${2:-}"
    dst="${3:-}"
    case "$src" in
      fake-cid-linux-amd64:/openbao-plugin-secrets-grafana)
        cp "${FAKE_IMAGE_BIN_DIR}/openbao-plugin-secrets-grafana_linux_amd64" "$dst"
        ;;
      fake-cid-linux-arm64-v8:/openbao-plugin-secrets-grafana)
        cp "${FAKE_IMAGE_BIN_DIR}/openbao-plugin-secrets-grafana_linux_arm64" "$dst"
        ;;
      *)
        echo "unexpected docker cp source: $src" >&2
        exit 2
        ;;
    esac
    exit 0
    ;;
  rm)
    exit 0
    ;;
esac
echo "unexpected docker command: $*" >&2
exit 2
`
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(dockerScript), 0o755); err != nil {
		t.Fatalf("write fake docker: %v", err)
	}
}
