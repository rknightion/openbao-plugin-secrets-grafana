---
description: Every metric that openbao-plugin-secrets-grafana exports, with its labels and what its value means.
kind: reference
reader: operator
---

# Metrics

`grafana/metrics` serves the Prometheus text format. Each mount and each OpenBao node counts for itself. The numbers restart with the plugin. To scrape them, see [Collect them](../operations.md#collect-them).

| Metric | Labels |
| --- | --- |
| `openbao_grafana_issue_total` | `type`, `outcome` |
| `openbao_grafana_revoke_total` | `type`, `outcome` |
| `openbao_grafana_cleanup_total` | `type`, `outcome` |
| `openbao_grafana_rotate_total` | `outcome` |
| `openbao_grafana_upstream_requests_total` | `operation`, `status` |
| `openbao_grafana_cleanup_overdue` | |
| `openbao_grafana_parent_retirement_overdue` | |
| `openbao_grafana_parent_usable` | |
| `openbao_grafana_parent_rotation_due_timestamp_seconds` | |
| `openbao_grafana_parent_expiry_timestamp_seconds` | |
| `openbao_grafana_build_info` | `version`, `revision` |

`outcome` is `success`, `rate_limited`, `skipped` or `error`. `skipped` means that `config` points at another address.

`openbao_grafana_parent_retirement_overdue` is 1 if the last periodic cleanup or `cleanup/retry` left an old parent token due for deletion. It is 0 during the scheduled grace period and when no retirement is pending. Retirement does not count towards `openbao_grafana_cleanup_overdue`.

The two times are missing when they do not apply: without `rotation_period`, or if the parent has no expiry. The engine learns the expiry only if `parent_identity` and `parent_token_name` are set.

`openbao_grafana_parent_usable` is 1 if the last check treated the parent as usable and 0 if the check failed. A failed check can mean Grafana could not be reached or, in `grafana` mode, that the parent cannot read service accounts. The check does not test every permission; see [`config/check`](api.md#grafanaconfigcheck). The engine checks about every ten minutes, and within a minute of a request that Grafana refuses with a 401.
