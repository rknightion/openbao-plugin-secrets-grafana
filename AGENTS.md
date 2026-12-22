# openbao-plugin-secrets-grafana

OpenBao secrets engine that issues short-lived Grafana service account tokens and Grafana Cloud access policy tokens.
Apache-2.0. The design, with the reasons and the rejected alternatives, is `docs/designs/grafana-secrets-engine.md`: read
it before changing behaviour, and update it when the build departs from it.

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

## Tasks

`just --list` shows them. `just check` is the pull request gate. `just test-integration` needs Docker and takes about two
minutes. Run `just` with stdin from `/dev/null`.
