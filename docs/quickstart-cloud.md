---
description: Issue short-lived Grafana Cloud access policy tokens and stack service account tokens with OpenBao.
kind: guide
reader: operator
---

# Quick start: Grafana Cloud

This is for one stack or many. It issues access policy tokens, for sending telemetry, Fleet Management and other Cloud services, and service account tokens, for a stack's own Grafana API.

## 1. Make the parent credential

In the Grafana Cloud portal, go to **Security > Access Policies** and create an access policy named `openbao`.

| To issue | Scopes the parent needs |
| --- | --- |
| Access policy tokens | `accesspolicies:read`, `accesspolicies:write`, `accesspolicies:delete` |
| Service account tokens | `stack-service-accounts:write` |
| Service account tokens for roles with `teams` or `rbac_roles` | `stack-service-accounts:write`, `stacks:read` |

Add `stacks:read` in any case. With it, each credential comes with the address to use it at, and you can name stacks by their slug.

Pick the smallest realm that works. A parent whose realm is one stack cannot create a policy for the whole organisation. A parent whose realm is the organisation can create any policy in it, **including one with scopes that the parent does not have**.

Add a token to the policy named `openbao-parent`, with no expiry, and save the value in `parent-token.txt`. Note the policy's region, such as `prod-eu-west-2`.

## 2. Configure the mount

```sh
bao write grafana/config \
    mode=cloud \
    region=prod-eu-west-2 \
    token=@parent-token.txt \
    parent_identity=openbao \
    parent_token_name=openbao-parent
bao write -f grafana/config/rotate-root
rm parent-token.txt
```

The second command replaces the token with one that only OpenBao knows, and deletes the one you made. It needs the three `accesspolicies` scopes. Leave it out if the parent issues only service account tokens. The engine can also [rotate on a schedule](operations.md#on-a-schedule).

## 3. Issue access policy tokens

Create an access policy for each lease:

```sh
bao write grafana/role/collector \
    credential_type=access_policy_token \
    scopes=metrics:write,logs:write,traces:write \
    realms='[{"type":"stack","identifier":"example"}]' \
    ttl=12h max_ttl=72h
bao read grafana/creds/collector
```

`identifier` is the stack's slug or numeric ID. For the whole organisation, use `"type":"org"` and its numeric ID, which the portal shows.

Or add tokens to a policy you already have, which uses less of the [rate limit](security.md#the-cloud-rate-limit):

```sh
bao write grafana/role/collector \
    credential_type=access_policy_token access_policy=collector-write ttl=12h max_ttl=72h
```

## 4. Issue service account tokens for a stack

The parent needs no credential for the stack itself:

```sh
bao write grafana/role/dashboards stack=example basic_role=Editor ttl=15m
bao read grafana/creds/dashboards
```

`stack` is the stack's slug: `example` for `example.grafana.net`. Use `service_account=<name>` in place of `basic_role` for a service account you already have.

For anything finer than a basic role, name teams and RBAC roles that exist on the stack:

```sh
bao write grafana/role/dashboards stack=example basic_role=None teams=ci-dashboards ttl=15m
bao write grafana/role/reports stack=example basic_role=None rbac_roles=fixed:reports:reader ttl=15m
```

A role with `teams` takes about six seconds longer to issue, because Grafana applies a new team membership with a delay.

For these roles, OpenBao must be able to reach the stack's own address. The engine makes an Admin service account there for each request, assigns the teams and RBAC roles with it, and deletes it, normally within a few seconds. Its name starts with `obao_helper-`, in case you have an alert on new Admin accounts.

## Use it in a CI job

OpenBao revokes a lease when the OpenBao token that asked for it ends, and Grafana then refuses the credential. So the login role of a CI job needs:

- `token_num_uses=0`. With a limit, the last use ends the token, and the Grafana credential with it.
- `token_ttl` at least as long as the job.

Revoke the OpenBao token in the last step, also after a failure: `bao token revoke -self`. That deletes the credential in Grafana at once.

## Replace a long-lived token

A collector needs its lease renewed, and a new token when the lease reaches `max_ttl`. OpenBao Agent does both. This template writes the token to a file:

```hcl
template {
  contents    = "{{ with secret \"grafana/creds/collector\" }}{{ .Data.token }}{{ end }}"
  destination = "/run/collector/grafana-token"
}
```

The same lease holds the addresses and user names to send to, such as `{{ .Data.otlp_url }}` and `{{ .Data.otlp_username }}`. See the [full list](reference/api.md#grafanacredsname).

### Give Alloy a credential

Grafana Alloy watches a file for changes, so it can use the one that OpenBao Agent writes:

```alloy
local.file "grafana_token" {
  filename  = "/run/collector/grafana-token"
  is_secret = true
}
```

Use `local.file.grafana_token.content` as the password. Alloy sees a new token without a restart.

Without an agent, Alloy's `remote.vault` can ask OpenBao itself. It only knows KV version 2, so it reads the [KV shape of the same credential](reference/api.md#grafanadatacredsname):

```alloy
remote.vault "grafana" {
  server = "https://openbao.example.com"
  path   = "grafana"
  key    = "creds/collector"

  auth.approle {
    role_id = "..."
    secret  = local.file.secret_id.content
  }
}
```

Use `remote.vault.grafana.data.token` as the password. Alloy renews the lease and asks for a new credential when it ends. Two settings matter:

- Give the login role a `token_period`, such as `token_period=1h`, and no `token_explicit_max_ttl`. When the login ends, OpenBao deletes the credential with it. Alloy 1.23 then logs in again, but keeps using the deleted credential until its lease would have ended.
- Leave `reread_frequency` unset. With it, every read issues another credential.

The policy of the login role needs `read` on `grafana/data/creds/collector`, and the `default` policy for renewing.

### Tools that read on a timer

A tool that reads `creds/` on a timer without renewing gets a new credential every time. That spends the rate limit and leaves each earlier credential alive until its lease ends.
