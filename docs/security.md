---
description: What the parent credential can do, who can use it, and what openbao-plugin-secrets-grafana cannot clean up.
---

# Security and limits

## The parent credential

Each mount stores one parent credential, seal-wrapped. No path returns it. Rotate it after you set up the mount, so that only OpenBao knows it.

**Whoever can write `grafana/role/*` can use everything the parent can reach.** In `grafana` mode that is its Grafana organisation. In `cloud` mode it is the parent's realm. A `cloud` parent can create policies with scopes that it does not hold, so limiting its scopes does not limit roles. Limiting its realm does.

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
path "grafana/role/*" {
  capabilities = ["read", "update", "delete", "list"]
}
path "grafana/cleanup" {
  capabilities = ["list"]
}
path "grafana/cleanup/retry" {
  capabilities = ["update"]
}
```

## Credentials that can outlive their lease

Some credentials can create others that OpenBao does not know about:

- access policy tokens with `accesspolicies:write` or `stack-service-accounts:write`
- service account tokens with the Admin role, or with permission to manage service accounts

Writing a role with one of those scopes, or `basic_role=Admin`, returns a warning. The engine does not check the permissions of an identity that already exists.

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

## What the engine cannot clean up

Before it creates anything, the engine records what it is about to create, and keeps the record until that is confirmed gone. If a deletion fails, it tries again about every minute, until 30 days after the token has expired. You can [see what is waiting](operations.md#credentials-that-could-not-be-deleted). These cases can still leave something:

- The mount is disabled by force, or while Grafana cannot be reached.
- The parent stays broken until 30 days after the token has expired.
- The parent is replaced by one from another organisation, or by one that can see less. The engine finds nothing and takes that as deleted. Use a new mount for another organisation, and revoke open leases before you reduce the parent's rights.

The token still expires. What can remain is a service account or access policy with no working token, or an expired token. To find them, search Grafana for names that start with `obao-`.

## What needs no token

`grafana/info` shows the plugin's version. `grafana/metrics` shows counts, and when the parent token rotates and expires. Neither shows the name of a role, stack or token.

An OpenBao policy cannot restrict these two paths. If that matters to you, block them in the proxy or firewall in front of OpenBao.
