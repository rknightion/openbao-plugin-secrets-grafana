package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The focused CI job has Bash but not just. Run the recipe's own shebang
// script with test-owned version arguments and stand-ins at the process edge.
func TestGrafanaFixtureStartup(t *testing.T) {
	justfile, err := os.ReadFile("../justfile")
	if err != nil {
		t.Fatal(err)
	}

	_, recipe, found := strings.Cut(string(justfile), "\ntest-integration ")
	if !found {
		t.Fatal("test-integration recipe not found")
	}

	_, recipe, found = strings.Cut(recipe, "\n    #!/usr/bin/env bash\n")
	if !found {
		t.Fatal("test-integration shebang not found")
	}

	var body strings.Builder
	for _, line := range strings.Split(recipe, "\n") {
		command, indented := strings.CutPrefix(line, "    ")
		if line != "" && !indented {
			break
		}

		body.WriteString(command + "\n")
	}

	script := strings.NewReplacer("{{ bao_version }}", "test", "{{ grafana_version }}", "test").Replace(body.String())
	dir := t.TempDir()
	bao := filepath.Join(dir, ".tools", "openbao-test")
	if err := os.MkdirAll(bao, 0o700); err != nil {
		t.Fatal(err)
	}

	write := func(path, data string) {
		t.Helper()

		if err := os.WriteFile(path, []byte(data), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(bao, "bao"), "#!/usr/bin/env bash\nexit 1\n")
	write(filepath.Join(dir, "docker"), `#!/usr/bin/env bash
set -eu
case "$1" in
    pull) ;;
    run)
        case " $* " in
            *' GF_SERVICE_ACCOUNTS_TOKEN_EXPIRATION_DAY_LIMIT=-1 '*) id=standard ;;
            *' GF_SERVICE_ACCOUNTS_TOKEN_EXPIRATION_DAY_LIMIT=1 '*) id=limited ;;
            *) exit 1 ;;
        esac
        touch "started.$id"
        echo "$id"
        ;;
    port) echo "$2:3000" ;;
    stop) shift; for id in "$@"; do touch "stopped.$id"; done ;;
    *) exit 1 ;;
esac
`)
	write(filepath.Join(dir, "curl"), `#!/usr/bin/env bash
set -eu
if [[ ! -f started.standard || ! -f started.limited ]]; then
    touch serial-startup
    exit 1
fi
case "${!#}" in
    http://standard:3000/api/health) touch ready.standard ;;
    http://limited:3000/api/health) touch ready.limited ;;
    *) exit 1 ;;
esac
`)
	write(filepath.Join(dir, "go"), `#!/usr/bin/env bash
set -eu
[[ -f ready.standard && -f ready.limited && "$GRAFANA_URL" == http://standard:3000 && "$GRAFANA_LIMITED_URL" == http://limited:3000 ]]
touch called-go
`)

	cmd := exec.CommandContext(t.Context(), "bash", "-c", script)
	cmd.Dir = dir
	cmd.Env = append(cmd.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if _, marker := os.Stat(filepath.Join(dir, "serial-startup")); marker == nil {
		t.Fatal("checked Grafana health before starting both fixtures")
	}

	if err != nil {
		t.Fatalf("integration recipe: %v\n%s", err, out)
	}

	for _, marker := range []string{"called-go", "stopped.standard", "stopped.limited"} {
		if _, err := os.Stat(filepath.Join(dir, marker)); err != nil {
			t.Errorf("missing %s: %v", marker, err)
		}
	}
}
