---
description: Rotate the parent, read the metrics and fix problems with openbao-plugin-secrets-grafana.
---

# Operations

## Rotate the parent

```sh
bao write grafana/config parent_identity=openbao parent_token_name=openbao-parent
bao write -f grafana/config/rotate-root
```

The first command is needed once. Check both names: the engine refuses a name that does not exist, but if you give the name of another token of the same identity, **that token is deleted**.

Rotation creates a new token, checks that it works, stores it, and deletes the old one. If the old one cannot be deleted yet, the response says so. The engine then tries every minute, and `grafana/config` shows `retiring_token_name` until it is done.

The new token has no expiry. A Grafana that limits the lifetime of tokens refuses to create it. There, make the new parent token by hand and write it to `config`.

In `cloud` mode, rotation needs `region` in `config` and the three `accesspolicies` scopes.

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
| `openbao_grafana_build_info` | `version`, `revision` |

`outcome` is `success`, `rate_limited`, `skipped` or `error`. `skipped` means that `config` points at another address.

Alert when `openbao_grafana_cleanup_overdue` stays above 0 for more than an hour. It means that something should be gone from Grafana and is not. The OpenBao log says why.

## Problems

| What you see | What to do |
| --- | --- |
| `HTTP 401` | The parent token is wrong, expired or deleted. Write a new one to `config` |
| `HTTP 403` | The parent lacks a permission. See the quick start for [self-managed Grafana](quickstart-oss.md#1-make-the-parent-credential) or [Grafana Cloud](quickstart-cloud.md#1-make-the-parent-credential) |
| `redirects are not followed` | Set `url` to the address in the message |
| `the response is not the expected JSON` | `url` points at something other than Grafana, often a login page in front of it |
| A TLS error about protocol versions | Grafana, or the proxy before it, cannot use TLS 1.3. Upgrade it, or set `tls_min_version=1.2` |
| `HTTP 400` that mentions token lifetimes | Lower the role's `max_ttl` to what Grafana allows |
| An issued token gets `HTTP 401` from Grafana | The role's `service_account` is disabled in Grafana. Grafana still makes tokens for a disabled account, but refuses them |

### Leases that OpenBao gave up on

OpenBao stops trying to revoke a lease after about ten minutes. The engine goes on, so the credential is still deleted when Grafana allows it. The lease stays in OpenBao's list:

```sh
bao read sys/leases type=irrevocable
```

When `openbao_grafana_cleanup_overdue` is back to 0, remove it:

```sh
bao lease revoke -force -prefix <lease_id>
```
