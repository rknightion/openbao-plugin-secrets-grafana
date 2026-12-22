# Loop: openbao-plugin-secrets-grafana
tier: guarded
gate: just check
ci-required: ci-success
ci-budget: 5m
grafana-stack: none
tracker: github
landing: pr

Public repository and credential broker: no real organisation, stack or account identifiers, tokens, email addresses or
private hostnames in any issue, pull request or document. Run `just` with stdin from `/dev/null`.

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
