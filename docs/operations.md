---
description: Check and rotate the parent, use the metrics, dashboard and alerts, and fix problems with openbao-plugin-secrets-grafana.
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

If you restore a backup of OpenBao from before a rotation, its parent token is gone from Grafana. Write a new one to `config`.

### Where Grafana limits token lifetimes

Grafana then refuses a parent with no expiry. Give the parent one, and a schedule to replace it in time:

```sh
bao write grafana/config rotation_period=240h parent_ttl=720h
```

`parent_ttl` must be at least twice `rotation_period`, so that a failed rotation can be repeated for a full period. Use it only where Grafana demands an expiry. If OpenBao is down until the parent expires, the mount stops until you write a new token.

If the parent that you made by hand expires sooner than the schedule expects, the engine rotates it half way to its expiry.

## Check the parent

```sh
bao read grafana/config/check
```

This tries the parent credential in Grafana. If Grafana does not accept it, the command fails with the reason. If it works but cannot be rotated, for example because somebody renamed its service account, there is a warning.

## Move Grafana to another address

1. Revoke the open leases: `bao lease revoke -prefix -sync grafana/creds`
2. Write the new `url` with `token` in the same write.

The engine never deletes at the new address what it created at the old one. It keeps those records, and finishes the work if `config` points back within 30 days.

## Metrics

`grafana/metrics` serves the Prometheus text format. Each mount and each OpenBao node counts for itself. The numbers restart with the plugin.

| Metric | Labels |
| --- | --- |
| `openbao_grafana_issue_total` | `type`, `outcome` |
| `openbao_grafana_revoke_total` | `type`, `outcome` |
| `openbao_grafana_cleanup_total` | `type`, `outcome` |
| `openbao_grafana_rotate_total` | `outcome` |
| `openbao_grafana_upstream_requests_total` | `operation`, `status` |
| `openbao_grafana_cleanup_overdue` | |
| `openbao_grafana_parent_usable` | |
| `openbao_grafana_parent_rotation_due_timestamp_seconds` | |
| `openbao_grafana_parent_expiry_timestamp_seconds` | |
| `openbao_grafana_build_info` | `version`, `revision` |

`outcome` is `success`, `rate_limited`, `skipped` or `error`. `skipped` means that `config` points at another address.

The two times are missing when they do not apply: without `rotation_period`, or if the parent has no expiry. The engine learns the expiry only if `parent_identity` and `parent_token_name` are set.

`openbao_grafana_parent_usable` is 1 if Grafana accepted the parent at the last check and 0 if it did not. The engine checks about every ten minutes, and within a minute of a request that Grafana refuses with a 401.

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
| `OpenBaoGrafanaParentNotUsable` | Grafana does not accept the parent, so nothing can be issued or revoked |
| `OpenBaoGrafanaIssueFailing` | More than half of the requests for credentials fail |
| `OpenBaoGrafanaCleanupOverdue` | Something should be gone from Grafana and is not |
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

It stops trying 30 days after the token has expired, and logs the name.

## Problems

| What you see | What to do |
| --- | --- |
| `HTTP 401` | The parent token is wrong, expired or deleted. Write a new one to `config` |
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
