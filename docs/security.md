---
description: What the parent credential can do, who can use it, and what openbao-plugin-secrets-grafana cannot clean up.
kind: explanation
reader: operator
---

# Security and limits

## The parent credential

Each mount stores one parent credential, seal-wrapped. No path returns it. Rotate it after you set up the mount, so that only OpenBao knows it.

**Whoever can write `grafana/role/*` can use everything the parent can reach.** In `grafana` mode that is its Grafana organisation. In `cloud` mode it is the parent's realm. A `cloud` parent can create policies with scopes that it does not hold, so limiting its scopes does not limit roles. Limiting its realm does.

The same goes for teams. A role can add accounts to **any team the parent may add members to**, even one with permissions that the parent lacks. RBAC roles are stricter: Grafana refuses one with permissions that the parent lacks.

To limit a `grafana` parent on Grafana Enterprise or Cloud, give it the basic role None and an RBAC role with these permissions. OSS has no such roles, so there the parent is always Admin.

| For | Permission | Scope |
| --- | --- | --- |
| All roles | `serviceaccounts:read`, `serviceaccounts:write`, `serviceaccounts:delete` | `serviceaccounts:*` |
| `basic_role` | `serviceaccounts:create` | |
| `teams` | `teams:read`, `teams.permissions:write` | `teams:id:<id>` for each team it may use |
| `rbac_roles` | `roles:read` | `roles:*` |
| `rbac_roles` | `users.roles:add`, `users.roles:remove` | `permissions:type:delegate` |

In `cloud` mode such limits are not possible: the parent can use every team, and every RBAC role that an Admin can grant. If that is too much for one stack, use a `grafana` mount for it, with a limited parent.

We tested these permissions on Grafana Cloud, not on self-managed Enterprise.

Give people only what they need:

```hcl
# Callers
path "grafana/creds/ci" {
  capabilities = ["read"]
}

# Administrators of the mount
path "grafana/config" {
  capabilities = ["read", "update", "delete"]
}
path "grafana/config/rotate-root" {
  capabilities = ["update"]
}
path "grafana/config/check" {
  capabilities = ["read"]
}
path "grafana/role/*" {
  capabilities = ["read", "update", "delete", "list"]
}
path "grafana/cleanup" {
  capabilities = ["list"]
}
path "grafana/cleanup/retry" {
  capabilities = ["update"]
}
path "grafana/cleanup/*" {
  capabilities = ["delete"]
}
```

## Credentials that can outlive their lease

Some credentials can create others that OpenBao does not know about:

- access policy tokens with `accesspolicies:write` or `stack-service-accounts:write`
- service account tokens with the Admin role, or with permission to manage service accounts, also through a team or RBAC role. Look for `serviceaccounts:` permissions in those

Writing a role with one of those scopes, or `basic_role=Admin`, returns a warning. The engine does not check the permissions of an identity, team or RBAC role that already exists.

## The Cloud rate limit

Grafana Cloud allows 600 changes to access policies an hour. Creating and deleting count.

| Role | Changes for each lease | Leases an hour |
| --- | --- | --- |
| `scopes` and `realms` | 3 | about 200 |
| `access_policy` | 2 | about 300 |

If callers use it all up, revocation waits too, and a revoked token works until the engine can delete it. Limit callers in OpenBao:

```sh
bao write sys/quotas/rate-limit/grafana-creds path='grafana/creds/*' rate=150 interval=1h
```

That does not cover the [KV shape](reference/api.md#grafanadatacredsname), `grafana/data/creds/*`. If a policy allows that path, `grafana/*` included, give it a quota of its own.

These limits are for access policies. We do not know of a published limit for service account calls through the Cloud API, and have not looked for one.

## What the engine cannot clean up

Before it creates anything, the engine records what it is about to create, and keeps the record until that is confirmed gone. If a deletion fails, it tries again about every minute, until 30 days after the token has expired, unless an operator [dismisses the overdue cleanup](operations.md#dismiss-one-overdue-cleanup). You can [see what is waiting](operations.md#credentials-that-could-not-be-deleted). These cases can still leave something:

- The mount is disabled by force, or while Grafana cannot be reached.
- The parent stays broken until 30 days after the token has expired.
- The parent is replaced by one from another organisation, or by one that can see less. The engine finds nothing and takes that as deleted. Use a new mount for another organisation, and revoke open leases before you reduce the parent's rights.

The token still expires. What can remain is a service account or access policy with no working token, or an expired token. To find them, search Grafana for names that start with `obao-`.

## What needs no token

`grafana/info` shows the plugin's version. `grafana/metrics` shows counts, whether the parent token works, and when it rotates and expires. Neither shows the name of a role, stack or token.

An OpenBao policy cannot restrict these two paths. If that matters to you, block them in the proxy or firewall in front of OpenBao.
