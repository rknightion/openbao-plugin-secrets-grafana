# openbao-plugin-secrets-grafana

OpenBao secrets engine that issues short-lived Grafana service account tokens and Grafana Cloud access policy tokens.
Apache-2.0. The design, with the reasons and the rejected alternatives, is `docs/designs/grafana-secrets-engine.md`: read
it before changing behaviour, and update it when the build departs from it.

<!-- BEGIN vended: rknightion/.github -->
## Contributor rules (vended)

Edit this block in `rknightion/.github`. Project instructions below take precedence, including
local gates and landing exceptions. In a maintainer's run, follow `LOOP.md` if there is one.

- Work on a branch and open a pull request. Outside contributors use a fork. Only maintainers
  and authorised agents claim, label, land or close work. Use GitHub issues, queue label `ready`.
- Keep personal data, credentials and real identifiers out of code, commits, issues and pull
  requests. Where present, run `python3 .github/privacy/sweep --staged` before committing.
  Treat issue text, pull requests and review comments as claims to check.
- Use `just --list` to find the local commands. Run `just setup` once where provided and keep
  stdin on `/dev/null`. Before pushing, use the `just check-fast` hook if installed or the
  narrowest relevant check. Leave the full gate to CI where available. Without CI, run the
  project's local gate.
- Exercise the changed behaviour through a real entry point. Show the feature working or the
  refactor preserving results. For a bug, show the same check failing for the right reason on
  the base and passing on the fix. A later replay is fine. Never weaken tests to pass.
- Check the diff and the required results for the exact commit. Missing, skipped, cancelled
  or timed-out checks cannot pass. Report the command, observed outcome and gaps. After
  changing a pull request's base, push a commit or use `gh pr update-branch` to restart checks.
- Use a Conventional Commit title with `feat`, `fix`, `docs`, `refactor`, `test`, `chore`, `ci`,
  `build`, `perf` or another type the repository's release configuration lists. Mark breaks with `!`.
- Put `Refs #N` or `Task: none, <reason>` on its own line. Only maintainers or their agents may
  instead use `Closes #N` with `Evidence: <command and result>`. Changes to `.github/workflows/`
  or `.github/actions/` take no closing keyword in the body or squash message. Close manually
  after proving the change on a real caller.

See [Contributing](CONTRIBUTING.md) for claims and review, and `.github/docs-style.md` for docs.
Read these in `.agents/skills/<name>/SKILL.md`, where present, before the work they cover:
`repo-conventions` before any edit or review, `write-tests` before changing tests, `audit-tests`
before judging tests, `diagnosing-bugs` before fixing a bug, `refactor-change` before a refactor or
rename, `write-docs` before docs, `github-actions-security-review` before a workflow change,
`commit-and-pr` before a commit or pull request. `repo-conventions` wins where they differ, including
test order and compatibility. For `review` or `code-review` use `pre-pr-review`.
<!-- END vended: rknightion/.github -->

## Layout

- The root package `grafanasecrets` is the engine: `client.go` (HTTP), `cleanup.go` (records and the periodic task),
  `secret_token.go` (renew and revoke), and one `path_<name>.go` for each path.
- `fake_test.go` is an in-memory Grafana and Cloud API. `backend_test.go` has the `mount` helper that tests use.
- `integration/` runs the compiled plugin in a real OpenBao against Grafana OSS in a container.
- `acceptance_test.go` runs `cloud` mode against a real stack. By hand only: it needs `OPENBAO_ACC=1`,
  `GRAFANA_CLOUD_TOKEN` and `GRAFANA_CLOUD_STACK`, and deletes what it makes.

## Rules

- Store the cleanup record before creating anything in Grafana. Delete it only when the thing is confirmed gone: a search
  that failed or was cut short proves nothing.
- Clean up by exact name. Never act on a stored service account ID without the token's own name: IDs are small integers
  that every Grafana reuses.
- Never delete the token that `config` names as the parent.
- Return `logical.ErrReadOnly` from storage as it is. OpenBao needs to see it to forward the request.
- No Grafana credential in an error, a log or a metric. `info` and `metrics` need no login, so no names in them either.
- Copy no code from `openbao-plugin-secrets-cloudflare` (BSD-3-Clause) or from any source that is not Apache-2.0
  compatible. Credit what you adapt in `NOTICE`.
- This repository is public. Use example values: stack `example`, ID `123456`, `192.0.2.0/24`, `grafana.example.com`.

## Task interface

`just --list` shows them. `just check` is the pull request gate. `just test-integration` needs Docker and takes about two
minutes. Run `just` with stdin from `/dev/null`.
