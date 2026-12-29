# Changelog

## [0.1.5](https://github.com/rknightion/openbao-plugin-secrets-grafana/compare/v0.1.4...v0.1.5) (2026-12-29)


### Bug Fixes

* explain stack selection refusals and rollback requirements ([#113](https://github.com/rknightion/openbao-plugin-secrets-grafana/issues/113)) ([f4e8012](https://github.com/rknightion/openbao-plugin-secrets-grafana/commit/f4e8012c4a93044f00550f69ac86cc2a2b7d3e78))

## [0.1.4](https://github.com/rknightion/openbao-plugin-secrets-grafana/compare/v0.1.3...v0.1.4) (2026-12-27)


### Features

* allow explicit dismissal of one overdue cleanup record ([#68](https://github.com/rknightion/openbao-plugin-secrets-grafana/issues/68)) ([a4a35eb](https://github.com/rknightion/openbao-plugin-secrets-grafana/commit/a4a35eb969476e4b5fa56d8f1ce01ae4ce9727b4))
* report scheduled retirement status separately ([#73](https://github.com/rknightion/openbao-plugin-secrets-grafana/issues/73)) ([cd9fccc](https://github.com/rknightion/openbao-plugin-secrets-grafana/commit/cd9fcccbc29eb88686fc855951a104243460c3ba))
* support listed stack choices and POST for leased credentials ([#72](https://github.com/rknightion/openbao-plugin-secrets-grafana/issues/72)) ([9a4e40c](https://github.com/rknightion/openbao-plugin-secrets-grafana/commit/9a4e40c37a66828f02dce700c7c223e3adc7fb4d))


### Bug Fixes

* clarify permission and rotation guidance and support optional lease attribution ([#66](https://github.com/rknightion/openbao-plugin-secrets-grafana/issues/66)) ([077d88a](https://github.com/rknightion/openbao-plugin-secrets-grafana/commit/077d88ae8f1992a22f5c4ee7bbd3a0a98c1076dc))
* **deps:** update module github.com/prometheus/common to v0.75.0 ([#57](https://github.com/rknightion/openbao-plugin-secrets-grafana/issues/57)) ([43e1d79](https://github.com/rknightion/openbao-plugin-secrets-grafana/commit/43e1d79902dbe567ef0065761dbff20034561457))
* reconcile overdue records after a failed cleanup link ([#79](https://github.com/rknightion/openbao-plugin-secrets-grafana/issues/79)) ([0cdd7ec](https://github.com/rknightion/openbao-plugin-secrets-grafana/commit/0cdd7ec6c5b27af2064233ff6b87030702eeab45))
* **release:** guard publish workflow against overwriting existing tags and assets ([#83](https://github.com/rknightion/openbao-plugin-secrets-grafana/issues/83)) ([bb6b823](https://github.com/rknightion/openbao-plugin-secrets-grafana/commit/bb6b823eb0befc39e1571490303beb2396fbdd68))


### Performance Improvements

* reuse resolved stacks and stop paging on exact matches ([#81](https://github.com/rknightion/openbao-plugin-secrets-grafana/issues/81)) ([55932bf](https://github.com/rknightion/openbao-plugin-secrets-grafana/commit/55932bf6420e9f379f7685f4dd4f9da9d8bf6816))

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
