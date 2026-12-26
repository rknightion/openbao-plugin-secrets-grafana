---
description: Check and rotate the parent, use the metrics, dashboard and alerts, and fix problems with openbao-plugin-secrets-grafana.
kind: guide
reader: operator
---

# Operations

## Rotate the parent

```sh
bao write grafana/config parent_identity=openbao parent_token_name=openbao-parent
bao write -f grafana/config/rotate-root
```

The first command is needed once. Check both names: the engine refuses a name that does not exist, but if you give the name of another token of the same identity, **that token is deleted**.

Rotation creates a new token, checks that it works, stores it, and deletes the old one. If the old one cannot be deleted yet, the response says so. The engine then tries every minute, and `grafana/config` shows `retiring_token_name` until it is done.

In `cloud` mode, rotation needs `region` in `config` and the three `accesspolicies` scopes.

Give each mount a parent of its own. If two mounts share a token, rotating one breaks the other.

### On a schedule

```sh
bao write grafana/config rotation_period=720h
```

The engine then replaces the parent every 30 days. The first time is one period after this command, so run `config/rotate-root` once by hand if somebody has seen the token. The response names the token that will be deleted, and when. Check it.

A scheduled rotation deletes the old token two to three minutes later, so that requests in progress can finish. `config/rotate-root` deletes it at once, which is what you want after a leak. If a rotation fails, the old parent stays in use and the engine tries again every ten minutes.

If a tool such as OpenTofu writes `config`, leave `token` and `parent_token_name` out of it once the engine rotates them. A tool that writes back the first token writes one that no longer exists.

If you restore a backup of OpenBao from before a rotation, its parent token is gone from Grafana. [Replace the parent by hand](#replace-the-parent-by-hand).

### Where Grafana limits token lifetimes

Grafana then refuses a parent with no expiry. Give the parent one, and a schedule to replace it in time:

```sh
bao write grafana/config rotation_period=240h parent_ttl=720h
```

`parent_ttl` must be at least twice `rotation_period`, so that a failed rotation can be repeated for a full period. Use it only where Grafana demands an expiry. If OpenBao is down until the parent expires, the mount stops until you [replace the parent by hand](#replace-the-parent-by-hand).

If the parent that you made by hand expires sooner than the schedule expects, the engine rotates it half way to its expiry.

### Replace the parent by hand

If the old token no longer works, create a new one in Grafana and write it to `grafana/config`. Writing `token` clears the old parent names. If scheduled rotation is on, choose one of these options in the same write:

- Keep the schedule: supply `token`, `parent_identity` and `parent_token_name` for the new token.
- Turn the schedule off: supply `token` and `rotation_period=0`. To turn it back on, set both new parent names along with a non-zero `rotation_period`.

## Check the parent

```sh
bao read grafana/config/check
```

This tries the parent credential in Grafana. If Grafana does not accept it, the command fails with the reason. If it works but cannot be rotated, for example because somebody renamed its service account, there is a warning. See [`config/check`](reference/api.md#grafanaconfigcheck) for the limits of its permission check.

## Move Grafana to another address

1. Revoke the open leases: `bao lease revoke -prefix -sync grafana/creds`
2. Write the new `url` with `token` in the same write. If scheduled rotation is on, follow [Replace the parent by hand](#replace-the-parent-by-hand) for the other settings.

The engine never deletes at the new address what it created at the old one. It keeps those records, and finishes the work if `config` points back within 30 days.

## Metrics

`grafana/metrics` serves the Prometheus text format. The [metrics reference](reference/metrics.md) lists every metric.

### Collect them

Give each mount a scrape job of its own, because the metrics do not name their mount:

```yaml
scrape_configs:
  - job_name: grafana-prod
    metrics_path: /v1/grafana/metrics
    static_configs:
      - targets: ["openbao.example.com:8200"]
```

In a cluster, list every node as a target.

### Dashboard and alerts

The repository has both:

- [`dashboard.json`](https://github.com/rknightion/openbao-plugin-secrets-grafana/blob/main/dashboard.json): in Grafana, go to **Dashboards > New > Import** and upload it. It shows a mount for each scrape job.
- [`alerts.yaml`](https://github.com/rknightion/openbao-plugin-secrets-grafana/blob/main/alerts.yaml): rules for Prometheus, Mimir or Grafana Cloud.

| Alert | Meaning |
| --- | --- |
| `OpenBaoGrafanaParentNotUsable` | The last parent check failed |
| `OpenBaoGrafanaIssueFailing` | More than half of the requests for credentials fail |
| `OpenBaoGrafanaCleanupOverdue` | Something should be gone from Grafana and is not |
| `OpenBaoGrafanaParentRetirementOverdue` | The previous parent token is still awaiting deletion five minutes after the engine reported it overdue |
| `OpenBaoGrafanaRotationLate` | The scheduled rotation is failing |
| `OpenBaoGrafanaParentExpires` | The parent expires within a week, and no schedule will replace it |

These numbers come from the engine, so they stop when OpenBao does. Watch OpenBao itself too.

## Credentials that could not be deleted

If Grafana cannot be reached or refuses, the engine tries again about every minute. To see what is waiting, and why:

```sh
bao list -detailed grafana/cleanup
```

After you fix the cause, you can wait a minute, or try at once:

```sh
bao write -f grafana/cleanup/retry
```

If `skipped` is not 0 and nothing else is wrong, run it again. After one error that could affect a whole Grafana, the engine leaves the rest for the next run.

For leased credentials the engine stops trying 30 days after the token has expired, and logs the name.

A previous parent token appears as `retiring_parent` in the detailed list and as `retiring_token_name` in `config` and `config/check`. It has no retry deadline. Check the `errors` from `cleanup/retry` and confirm the new parent can delete tokens. If you restore the previous token, supply its `parent_identity` and `parent_token_name` in the same write as `token` so the engine recognises it as the current parent.

### Dismiss one overdue cleanup

If retries cannot help, check the Grafana instance, stack or region shown in the list first. Make sure the named token or identity is gone. If it is still there, remove it in Grafana before dismissing the cleanup.

```sh
bao delete 'grafana/cleanup/<name>'
```

Replace `<name>` with the exact name from the list. Dismissal stops retries and removes that cleanup from the overdue count. It does not delete anything in Grafana. The plugin logs the caller's OpenBao entity ID, or their OpenBao display name if they have no entity. Use the logged request ID to look up the caller in the OpenBao audit log.

## Problems

| What you see | What to do |
| --- | --- |
| `HTTP 401` | The parent token is wrong, expired or deleted. [Replace the parent by hand](#replace-the-parent-by-hand) |
| `HTTP 403` | The parent lacks a permission. See the quick start for [self-managed Grafana](quickstart-oss.md#1-make-the-parent-credential) or [Grafana Cloud](quickstart-cloud.md#1-make-the-parent-credential) |
| `redirects are not followed` | Set `url` to the address in the message |
| `the response is not the expected JSON` | `url` points at something other than Grafana, often a login page in front of it |
| A TLS error about protocol versions | Grafana, or the proxy before it, cannot use TLS 1.3. Upgrade it, or set `tls_min_version=1.2` |
| `HTTP 400` that mentions token lifetimes | Lower the role's `max_ttl` to what Grafana allows. For rotation, see [Where Grafana limits token lifetimes](#where-grafana-limits-token-lifetimes) |
| `HTTP 403` on a credential's first call, from a role with `teams` | Grafana took longer than six seconds to apply the team. Try again after a few seconds, or use an existing service account, which has no such delay |
| `is disabled in Grafana` | Somebody disabled the role's service account, or made its access policy inactive. Enable it in Grafana. The engine never does that itself |

### Leases that OpenBao gave up on

OpenBao stops trying to revoke a lease after about ten minutes. The engine goes on, so the credential is still deleted when Grafana allows it. The lease stays in OpenBao's list:

```sh
bao read sys/leases type=irrevocable
```

When `openbao_grafana_cleanup_overdue` is back to 0, remove it:

```sh
bao lease revoke -force -prefix <lease_id>
```
