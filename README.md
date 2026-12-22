# openbao-plugin-secrets-grafana - OpenBao secrets engine for Grafana

[![CI](https://github.com/rknightion/openbao-plugin-secrets-grafana/actions/workflows/ci.yml/badge.svg)](https://github.com/rknightion/openbao-plugin-secrets-grafana/actions/workflows/ci.yml)
[![Licence](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)
[![Documentation](https://img.shields.io/badge/docs-m7kni.io-003f40)](https://m7kni.io/openbao-plugin-secrets-grafana/)

An [OpenBao](https://openbao.org) secrets engine that issues short-lived Grafana credentials and deletes them when their lease ends. It works with self-managed Grafana (OSS or Enterprise) and with Grafana Cloud.

| Token | What it is for | Self-managed (OSS or Enterprise) | Grafana Cloud |
| --- | --- | --- | --- |
| Service account token (`glsa_`) | Grafana's own API: dashboards, data sources, alert rules | yes | yes, on one stack or many |
| Access policy token (`glc_`) | Cloud services: sending metrics, logs and traces, Fleet Management, managing stacks | not a feature of self-managed Grafana | yes, for one stack or the whole organisation |

On Grafana Cloud, use `mode=cloud`, even if you have only one stack. It issues both kinds of token. The default mode is for self-managed Grafana.

A role either issues tokens for a service account or access policy you already have, or creates one for each lease and deletes it afterwards.

## Quick look

```sh
bao secrets enable -path=grafana openbao-plugin-secrets-grafana
bao write grafana/config url=https://grafana.example.com token=@parent-token.txt
bao write grafana/role/dashboards basic_role=Editor ttl=15m
bao read grafana/creds/dashboards
```

## Documentation

Read it at [m7kni.io/openbao-plugin-secrets-grafana](https://m7kni.io/openbao-plugin-secrets-grafana/), or here:

- [Installation](docs/installation.md)
- [Quick start for self-managed Grafana](docs/quickstart-oss.md)
- [Quick start for Grafana Cloud](docs/quickstart-cloud.md)
- [API reference](docs/reference/api.md)
- [Metrics](docs/reference/metrics.md)
- [Security and limits](docs/security.md)
- [Operations](docs/operations.md), with a [dashboard](dashboard.json) and [alert rules](alerts.yaml)
- [Design](docs/designs/grafana-secrets-engine.md)

## Status

Before v1.0.0 the API may change. Tested with OpenBao 2.7.3, Grafana OSS 13.4.1 and Grafana Cloud.

## Development

```sh
just setup             # once: Go modules and pinned tools
just check             # format, lint, vulnerability scan, unit tests
just test-integration  # real OpenBao and Grafana OSS; needs Docker
```

## Licence

[Apache-2.0](LICENSE). See [NOTICE](NOTICE). This project is not affiliated with Grafana Labs or the OpenBao project.
