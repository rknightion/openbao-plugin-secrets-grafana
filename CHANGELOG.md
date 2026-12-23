# Changelog

## [0.1.3](https://github.com/rknightion/openbao-plugin-secrets-grafana/compare/v0.1.2...v0.1.3) (2026-12-23)


### Features

* read a credential in the shape of a KV version 2 secret ([#49](https://github.com/rknightion/openbao-plugin-secrets-grafana/issues/49)) ([0d34766](https://github.com/rknightion/openbao-plugin-secrets-grafana/commit/0d34766914228337864c7cd2e8f9c3d05654e58c))

## [0.1.2](https://github.com/rknightion/openbao-plugin-secrets-grafana/compare/v0.1.1...v0.1.2) (2026-12-23)


### Bug Fixes

* do not promise permissions that the parent check did not test ([#28](https://github.com/rknightion/openbao-plugin-secrets-grafana/issues/28)) ([6470a0d](https://github.com/rknightion/openbao-plugin-secrets-grafana/commit/6470a0d0162e320e982f489c242944de33282391))

## [0.1.1](https://github.com/rknightion/openbao-plugin-secrets-grafana/compare/v0.1.0...v0.1.1) (2026-12-22)


### Features

* check the parent credential, and ship a dashboard and alert rules ([#24](https://github.com/rknightion/openbao-plugin-secrets-grafana/issues/24)) ([6a05249](https://github.com/rknightion/openbao-plugin-secrets-grafana/commit/6a05249b573a9c49dd3c14e672136a93d1470b9b))
* give created service accounts existing RBAC roles and teams ([#21](https://github.com/rknightion/openbao-plugin-secrets-grafana/issues/21)) ([69fffc4](https://github.com/rknightion/openbao-plugin-secrets-grafana/commit/69fffc440bd1a5c96ae25a4d76d25dde6e469133))
* list and retry waiting cleanups ([#19](https://github.com/rknightion/openbao-plugin-secrets-grafana/issues/19)) ([6362653](https://github.com/rknightion/openbao-plugin-secrets-grafana/commit/6362653f57c4dc3c3eaae5bfb3bbf2befe34d740))
* rotate the parent credential on a schedule ([#17](https://github.com/rknightion/openbao-plugin-secrets-grafana/issues/17)) ([08d49c0](https://github.com/rknightion/openbao-plugin-secrets-grafana/commit/08d49c00b0828b73afd58ed6e237634ee90403a4))
* shorter ttl on request, addresses with credentials, and stack slugs in realms ([#22](https://github.com/rknightion/openbao-plugin-secrets-grafana/issues/22)) ([06e1101](https://github.com/rknightion/openbao-plugin-secrets-grafana/commit/06e1101785b66f159be20fdb63bf7ba7d17dc3e3))


### Bug Fixes

* keep no cleanup for something that Grafana refused to create ([#23](https://github.com/rknightion/openbao-plugin-secrets-grafana/issues/23)) ([45d5f70](https://github.com/rknightion/openbao-plugin-secrets-grafana/commit/45d5f70981ecbad59a953ff6ffa7d3bfc7525438))

## 0.1.0 (2026-12-22)


### Features

* issue short-lived Grafana service account and access policy tokens ([#1](https://github.com/rknightion/openbao-plugin-secrets-grafana/issues/1)) ([4398fd4](https://github.com/rknightion/openbao-plugin-secrets-grafana/commit/4398fd47d7ddd3b9195360477b8cb5bf48d0e9f1))


### Bug Fixes

* keep the hint about token lifetimes in the error ([#4](https://github.com/rknightion/openbao-plugin-secrets-grafana/issues/4)) ([44cfdb9](https://github.com/rknightion/openbao-plugin-secrets-grafana/commit/44cfdb9ebda7888783391b8557ae52af6dfea159))
* refuse to issue for a disabled identity ([#7](https://github.com/rknightion/openbao-plugin-secrets-grafana/issues/7)) ([2c6cb8d](https://github.com/rknightion/openbao-plugin-secrets-grafana/commit/2c6cb8d64632711c98f54155da49de444c29ad4b))
