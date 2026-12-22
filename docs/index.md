---
description: OpenBao secrets engine that issues short-lived Grafana service account tokens and Grafana Cloud access policy tokens, and deletes them when the lease ends.
---

# openbao-plugin-secrets-grafana

This [OpenBao](https://openbao.org) secrets engine issues short-lived Grafana credentials. Each one is tied to an OpenBao lease. When the lease ends, the engine deletes the credential in Grafana. Each one also has an expiry in Grafana itself, so it stops working even if OpenBao is down.

## Choose a mode

| You have | Mode | You can issue |
| --- | --- | --- |
| Self-managed Grafana, OSS or Enterprise | `grafana` (default) | Service account tokens |
| One Grafana Cloud stack, and only a service account token for it | `grafana` | Service account tokens for that stack |
| A Grafana Cloud organisation and an access policy token | `cloud` | Access policy tokens, and service account tokens on any stack the policy covers |

Start with the [quick start for self-managed Grafana](quickstart-oss.md) or the [quick start for Grafana Cloud](quickstart-cloud.md).

## Choose how a role gets its permissions

A role does one of two things:

- **Use an existing identity.** Name a service account or access policy. Each lease adds a token to it, and removes that token at the end. Use this when somebody manages permissions elsewhere, such as in Terraform.
- **Create an identity for each lease.** Give a basic role, or scopes and realms. Each lease gets its own service account or access policy, and it is deleted at the end.

## More

- [Installation](installation.md)
- [API reference](reference/api.md)
- [Security and limits](security.md): what the parent credential can do, and what the engine cannot clean up
- [Operations](operations.md): rotation, metrics and fixing problems
- [Design](designs/grafana-secrets-engine.md): why it works this way
