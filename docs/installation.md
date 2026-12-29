---
description: Install openbao-plugin-secrets-grafana from its OCI image or a release binary and enable the secrets engine.
kind: guide
reader: operator
---

# Installation

You need OpenBao 2.7 or later on `linux/amd64` or `linux/arm64`. The test suite also passes on 2.6.6, but changes are not checked against it. Grafana 11.6, 12.4, 13.0 and 13.4 pass it too.

Each release has an OCI image at `ghcr.io/rknightion/openbao-plugin-secrets-grafana`, a binary for each architecture, and `checksums.txt`.

## From the OCI image

OpenBao can download and register the plugin itself. Add this to its configuration file:

```hcl
plugin_directory     = "/openbao/plugins"
plugin_auto_download = true
plugin_auto_register = true

plugin "secret" "openbao-plugin-secrets-grafana" {
  image       = "ghcr.io/rknightion/openbao-plugin-secrets-grafana:<release-tag>@sha256:<image-digest>"
  version     = "<release-tag>"
  binary_name = "openbao-plugin-secrets-grafana"
  sha256sum   = "<sha256 of the binary, from checksums.txt>"
}
```

OpenBao must be able to write to `plugin_directory`.

## From a release binary

1. Download the binary and `checksums.txt` from the [releases page](https://github.com/rknightion/openbao-plugin-secrets-grafana/releases).
2. Check it and put it in the `plugin_directory`:

    ```sh
    sha256sum --ignore-missing -c checksums.txt
    install -m 0755 openbao-plugin-secrets-grafana_linux_amd64 /openbao/plugins/openbao-plugin-secrets-grafana
    ```

3. Register it:

    ```sh
    bao plugin register \
        -sha256="$(sha256sum /openbao/plugins/openbao-plugin-secrets-grafana | cut -d ' ' -f1)" \
        -version="<release-tag>" \
        secret openbao-plugin-secrets-grafana
    ```

## Enable it

```sh
bao secrets enable -path=grafana openbao-plugin-secrets-grafana
bao read grafana/info
```

These docs use the path `grafana`. Use one mount for each Grafana organisation or Grafana Cloud organisation.

## Upgrade

Register the new version next to the old one, move the mount to it, and reload it:

1. Put the new binary in the `plugin_directory` under a name of its own, such as `openbao-plugin-secrets-grafana-v0.1.1`. Leave the old one in place.
2. Register it and switch:

    ```sh
    bao plugin register \
        -sha256="<sha256 of the new binary>" \
        -command=openbao-plugin-secrets-grafana-v0.1.1 \
        -version=v0.1.1 \
        secret openbao-plugin-secrets-grafana
    bao secrets tune -plugin-version=v0.1.1 grafana
    bao plugin reload -mounts=grafana/
    ```

3. `bao read grafana/info` shows the version that runs.

The configuration, roles and leases stay in storage. Before going back, check that the older version supports the settings and requests you use. Then tune the mount to the old version and reload again.

!!! warning "Rolling back from v0.1.4 to v0.1.3"

    Before rolling back, set a default `stack` on any Grafana Cloud service account role that uses `allowed_stacks` without a default. Otherwise, v0.1.3 cannot issue credentials for that role.

    Switch callers from `bao write` (POST) to `bao read` (GET) on `grafana/creds/<name>` and stop passing `stack` on credential requests. v0.1.3 does not support POST or per-request stack selection.

In a cluster:

- Put the new binary on **every** node before you run `bao secrets tune`. A node without it loses the mount and answers 404 until you add the binary and reload again.
- Add `-scope=global` to the reload. Without it, only the node that you ask reloads, and the others keep running the old version.
- `bao read grafana/info` answers for the node that you ask, so read it on each one.

## Verify a release

The image and binaries have build provenance:

```sh
gh attestation verify openbao-plugin-secrets-grafana_linux_amd64 --repo rknightion/openbao-plugin-secrets-grafana
```
