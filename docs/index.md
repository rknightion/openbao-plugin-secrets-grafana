---
description: OpenBao secrets engine that issues short-lived Grafana service account tokens and Grafana Cloud access policy tokens, and deletes them when the lease ends.
---

# openbao-plugin-secrets-grafana

This [OpenBao](https://openbao.org) secrets engine issues short-lived Grafana credentials. Each one is tied to an OpenBao lease. When the lease ends, the engine deletes the credential in Grafana. Each one also has an expiry in Grafana itself, so it stops working even if OpenBao is down.

## Choose a mode

| You have | Mode | Parent credential | You can issue |
| --- | --- | --- | --- |
| Self-managed Grafana, OSS or Enterprise | `grafana` (default) | Service account token | Service account tokens |
| Grafana Cloud, one stack or many | `cloud` | Access policy token | Service account tokens and access policy tokens |

The two kinds of token do different jobs:

- **Service account tokens** (`glsa_`) are for Grafana's own API: dashboards, data sources, alert rules.
- **Access policy tokens** (`glc_`) exist only in Grafana Cloud. They are for its other services: sending metrics, logs and traces, [Fleet Management](https://grafana.com/docs/grafana-cloud/send-data/fleet-management/), and managing stacks. They do not work on a stack's own Grafana API. An access policy can cover one stack or the whole organisation.

If you cannot get an access policy token for your Cloud stack, `grafana` mode also works with a service account token from that stack. It then issues service account tokens only.

Start with the [quick start for self-managed Grafana](quickstart-oss.md) or the [quick start for Grafana Cloud](quickstart-cloud.md).

## Choose how a role gets its permissions

A role does one of two things:

- **Use an existing identity.** Name a service account or access policy. Each lease adds a token to it, and removes that token at the end. Use this when somebody manages permissions elsewhere, such as in Terraform.
- **Create an identity for each lease.** Give a basic role with optional teams and RBAC roles, or scopes and realms. Each lease gets its own service account or access policy, and it is deleted at the end.

## More

- [Installation](installation.md)
- [API reference](reference/api.md)
- [Metrics](reference/metrics.md)
- [Security and limits](security.md): what the parent credential can do, and what the engine cannot clean up
- [Operations](operations.md): checking and rotating the parent, collecting metrics, dashboard and alerts, and fixing problems
- [Design](designs/grafana-secrets-engine.md): why it works this way
