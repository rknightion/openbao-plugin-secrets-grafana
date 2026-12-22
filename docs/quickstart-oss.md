---
description: Issue short-lived service account tokens from self-managed Grafana with OpenBao.
kind: guide
reader: operator
---

# Quick start: self-managed Grafana

For Grafana Cloud, use the [Grafana Cloud quick start](quickstart-cloud.md), even for a single stack. The steps here work on a Cloud stack too, with its own address, such as `https://example.grafana.net`, but they cannot issue access policy tokens.

## 1. Make the parent credential

In Grafana, go to **Administration > Users and access > Service accounts**. Add a service account named `openbao` with the **Admin** role. Add a token to it named `openbao-parent`, with no expiry, and save the value in `parent-token.txt`.

## 2. Configure the mount

```sh
bao write grafana/config \
    url=https://grafana.example.com \
    token=@parent-token.txt \
    parent_identity=openbao \
    parent_token_name=openbao-parent
bao write -f grafana/config/rotate-root
rm parent-token.txt
```

The first command checks the token against Grafana before it stores it. The second replaces the token with one that only OpenBao knows, and deletes the one you made. The engine can also [do that on a schedule](operations.md#on-a-schedule).

## 3. Issue tokens for a service account you have

```sh
bao write grafana/role/ci service_account=ci-deployer ttl=15m max_ttl=1h
bao read grafana/creds/ci
```

```text
Key                Value
---                -----
lease_id           grafana/creds/ci/...
lease_duration     15m
lease_renewable    true
credential_type    service_account_token
expires_at         2026-01-01T13:01:00Z
identity_id        12
token              glsa_...
token_id           34
token_name         obao-ci-...
```

## 4. Or create a service account for each lease

```sh
bao write grafana/role/dashboards basic_role=Editor ttl=15m
bao read grafana/creds/dashboards
```

`basic_role` is `None`, `Viewer`, `Editor` or `Admin`.

For anything finer, make a team in Grafana, give it access to the folders it needs, and name it in the role:

```sh
bao write grafana/role/dashboards basic_role=None teams=ci-dashboards ttl=15m
```

Issuing then takes about six seconds longer, because Grafana applies a new team membership with a delay. With Grafana Enterprise or Cloud, a role can also name existing RBAC roles: `rbac_roles=fixed:reports:reader`. The engine only assigns teams and RBAC roles. It never creates or changes them.

## 5. End a lease

```sh
bao lease revoke <lease_id>
```

The token stops working at once.

## 6. Let a caller use a role

```hcl
path "grafana/creds/ci" {
  capabilities = ["read"]
}
```

Read [Security and limits](security.md) before you let anybody write `grafana/role/*`.
