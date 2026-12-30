# Loop: openbao-plugin-secrets-grafana
tier: guarded
gate: just check
ci-required: ci-success
ci-budget: 5m
grafana-stack: none
tracker: github
landing: pr
guarded-paths: backend.go, cleanup.go, client.go, fields.go, grants.go, path_cleanup.go, path_config.go, path_creds.go, path_roles.go, path_rotate_root.go, secret_token.go, stacks.go, Containerfile, .github/privacy/**, .github/workflows/arm-automerge.yml, .github/workflows/auto-rc.yml, .github/workflows/ghcr-cleanup.yml, .github/workflows/publish.yml, .github/workflows/release-please.yml, LOOP.md

Public repository and credential broker: no real organisation, stack or account identifiers, tokens, email addresses or
private hostnames in any issue, pull request or document. Run `just` with stdin from `/dev/null`.

## Focused red proof

Dispatch the pushed comparator and fix SHAs in parallel with the same selector. Check that the selected test fails as
expected on the comparator and passes on the fix. Required pull request checks still apply.

```sh
gh workflow run red-proof.yml --repo rknightion/openbao-plugin-secrets-grafana -f ref="$sha" -f package=. -f run_pattern='^TestConfigRefuses$'
```

## Queue

- The queue is open issues labelled `ready`:
  `gh issue list --repo rknightion/openbao-plugin-secrets-grafana --state open --label ready`
- Keep exactly one status label on each open issue, except Renovate's dependency dashboard.

## Credentials

- `acceptance_test.go` uses a live Grafana Cloud token and is **root-only**. Lanes only compile it, through `just lint`.

## Traps

- Never label a `release-please` pull request `release: ready` without the owner's explicit approval.
- `go build -ldflags -X` ignores a symbol that does not exist. `publish.yml` checks `--version` for that reason.
- Never run `publish.yml` again for a version that is already released: OpenBao pins hashes. Release a new version.
