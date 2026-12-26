---
description: The design of openbao-plugin-secrets-grafana, with its reasons and rejected alternatives.
kind: design
reader: contributor
design_status: built
---

# OpenBao secrets engine for Grafana

This page records the design of the engine. For how it works today, see [Security and limits](../security.md) and the [API reference](../reference/api.md).

*   **Author:** Rob Knight
*   **Review:** Approved by a non-interactive EGM design review
*   **Date:** 2026-12-22

## Overview

This is a new OpenBao secrets engine, `openbao-plugin-secrets-grafana`. It issues short-lived Grafana credentials and removes them when their OpenBao lease ends. It issues two kinds:

*   **Service account tokens** (`glsa_...`), used against one Grafana instance: OSS, Enterprise, or a Grafana Cloud stack.
*   **Access policy tokens** (`glc_...`), used against Grafana Cloud: sending telemetry, querying it, or managing the organisation.

It is the third of a family with [openbao-plugin-secrets-github](https://github.com/rknightion/openbao-plugin-secrets-github) and [openbao-plugin-secrets-cloudflare](https://github.com/rknightion/openbao-plugin-secrets-cloudflare) (the "siblings"), and follows their packaging, CI and conventions. Unlike them it is not a fork. It is Apache-2.0.

### Terms

*   **Mount**: one enabled copy of the engine, at a path such as `grafana/`.
*   **Parent credential**: the credential stored in a mount's `config`, with which the engine creates and deletes everything else.
*   **Identity**: the thing a token belongs to and gets its permissions from. A service account for `glsa_` tokens, an access policy for `glc_` tokens.
*   **Role**: a named OpenBao entry that says what a caller gets.
*   **Stack**: one Grafana Cloud tenant with its own Grafana instance. It has a slug (`mystack`), used in URLs, and a numeric ID (`123456`), used in realms. The Cloud portal and API show both.
*   **Region**: where an access policy is stored, for example `prod-eu-west-2`. Every access policy call needs it. It is normally the region of the stack the policy covers.
*   **Realm**: what an access policy covers, either one stack or the whole organisation, named by its numeric ID.

## The Problem

1.  Grafana tokens created by hand can have no expiry. Their copies in CI systems and agent configuration are not tracked, and a leaked one works until somebody revokes it.
2.  Self-managed Grafana users have only service accounts. Grafana Cloud users have service accounts and access policies, with two different APIs. A tool that assumes Cloud is useless to the first group, and one that knows only service accounts cannot replace long-lived access policy tokens.
3.  Expiry alone does not clean up. Service accounts and access policies never expire, and an expired service account token keeps its name reserved in the organisation until it is deleted.

## Goals

*   **G1 - Works with OSS alone.** A user with one self-managed Grafana configures a URL and a token, and never meets a Cloud setting.
*   **G2 - Works with Grafana Cloud from one mount.** One access policy token as parent can issue access policy tokens and service account tokens for the stacks it covers.
*   **G3 - Issued credentials end.** Every token returned by `creds/` has an expiry set in Grafana itself, so it stops working even if OpenBao is down. Ending the lease deletes the token, and the identity too if the engine created it for that lease.
*   **G4 - Failures get cleaned up.** After a crash, a lost response, or a revocation that Grafana refused, the engine itself deletes what was left, as long as the mount still exists and still points at the same Grafana. The Risks section lists what it cannot clean up.
*   **G5 - The parent can be rotated** without handing the new value to a person.
*   **G6 - Tested against real software.** CI runs the compiled plugin in a real OpenBao server against a real Grafana OSS container.
*   **G7 - Same packaging as the siblings**: reproducible linux amd64/arm64 binaries and a scratch OCI image.

## Non-Goals

*   **No limit on what a role may grant.** Anyone who can write roles can use all the parent's authority. OpenBao ACLs on `role/*` are the control. The ceiling is what the parent can reach: its Grafana organisation in `grafana` mode, its realm in `cloud` mode.
*   **No folder permissions, and no new RBAC roles or teams.** A role can assign RBAC roles and teams that [exist already](existing-roles-and-teams.md).
*   **No legacy Grafana API keys**, no HashiCorp Vault support, no management of stacks or dashboards.
*   **No pool of parents to get past the Cloud rate limit.**
*   **No username and password parents.** A service account token belongs to one organisation, so a Grafana with several organisations uses one mount for each.

## Critical User Journeys

### CUJ 1: OSS user, existing service account
*   **Given**: Grafana OSS, and a service account named `ci-deployer` that already has the folder permissions a CI job needs.
*   **When**: The operator runs `bao write grafana/config url=https://grafana.example.com token=glsa_...`, then `bao write grafana/role/ci service_account=ci-deployer ttl=15m max_ttl=1h`. The job runs `bao read grafana/creds/ci`.
*   **Then**: The job gets a token for `ci-deployer` that Grafana itself will expire about an hour after it was issued. When the lease ends the token is deleted. The account is untouched.

### CUJ 2: OSS user, throwaway service account
*   **Given**: The same mount.
*   **When**: The operator writes `bao write grafana/role/viewer basic_role=Viewer ttl=15m` and a caller reads `grafana/creds/viewer`.
*   **Then**: The engine creates a service account and one token for it. When the lease ends the service account is deleted, which deletes its token. The role sets no `max_ttl`, so it equals `ttl`: if OpenBao were down, Grafana would expire the token after about 15 minutes.

### CUJ 3: Cloud user replaces a long-lived access policy token
*   **Given**: A parent access policy token.
*   **When**: The operator runs `bao write grafana/config mode=cloud token=glc_... region=prod-eu-west-2` and `bao write grafana/role/alloy credential_type=access_policy_token scopes=metrics:write,logs:write realms='[{"type":"stack","identifier":"123456"}]' ttl=24h max_ttl=72h`.
*   **Then**: Each read creates a policy with those scopes and one token. When the lease ends the policy is deleted, which deletes the token. A long-running collector needs its lease renewed for up to 72 hours, and then a new token. OpenBao Agent can do this with a template that writes the token to a file. The docs warn that a tool which reads the path on a timer, without renewing, creates a new credential each time and spends the rate limit.

### CUJ 4: Cloud user issues service account tokens for a stack
*   **Given**: The mount from CUJ 3, whose parent also holds `stack-service-accounts:write`.
*   **When**: The operator writes `bao write grafana/role/tf stack=mystack basic_role=Admin ttl=30m`.
*   **Then**: A read returns a `glsa_` token for that stack. No service account token for the stack had to be stored first.

### CUJ 5: Rotate the parent
*   **Given**: A config that names the parent's own identity and token (`parent_identity`, `parent_token_name`).
*   **When**: The operator runs `bao write -f grafana/config/rotate-root`.
*   **Then**: The engine creates a new token under the same identity, stores it, and deletes the old one.

## Technical Plan

### 1. Two modes, two credential types

`config` has a `mode`:

| Mode | Parent credential | Can issue | Use it for |
| --- | --- | --- | --- |
| `grafana` (default) | Service account token | Service account tokens in that token's organisation | OSS, Enterprise, or one Cloud stack without an organisation-level credential |
| `cloud` | Access policy token | Access policy tokens, and service account tokens on any stack the parent covers | Grafana Cloud organisations |

In `cloud` mode, service account calls go to the Cloud API, which passes them on to the stack's Grafana. The operator never needs to store a credential for the stack itself. A role with `rbac_roles` or `teams` makes a short-lived one for each request, because the Cloud API does not pass those calls on.

A user of `grafana` mode needs no Cloud settings: fields that belong to the other mode are refused with a message that names the mode. A mount talks to one Grafana organisation or one Cloud organisation. Use more mounts for more. The mode is fixed once `config` exists; to change it, or to move to another organisation, use another mount.

```mermaid
flowchart LR
  C[Caller] -->|read creds/role| B[OpenBao + engine]
  B -->|mode=grafana: URL/api/serviceaccounts| G[One Grafana instance]
  B -->|mode=cloud: /instances/SLUG/api/serviceaccounts| P[Cloud API] --> S[Stack's Grafana]
  B -->|mode=cloud: /v1/accesspolicies, /v1/tokens| P
```

#### What the parent needs

| Mode and use | Parent |
| --- | --- |
| `grafana` | A service account with the Admin basic role. Where the edition has RBAC: the permissions to read, create, write and delete service accounts, and those [for RBAC roles and teams](existing-roles-and-teams.md#who-may-grant-what) |
| `cloud`, access policy tokens | `accesspolicies:read`, `accesspolicies:write`, `accesspolicies:delete` |
| `cloud`, service account tokens | `stack-service-accounts:write`, and `stacks:read` for roles with `rbac_roles` or `teams` |
| `cloud`, addresses in responses, and stack slugs in `realms` | `stacks:read` |
| Rotation in `grafana` mode | Nothing more |
| Rotation in `cloud` mode | The three `accesspolicies` scopes, and `region` in the config |

### 2. One rule for permissions: attach or create

Each role picks one of two ways to get an identity, and the choice means the same for both credential types:

| | Attach to an existing identity | Create an identity for each lease |
| --- | --- | --- |
| Service account token | `service_account` (its name) | `basic_role` (None, Viewer, Editor, Admin), optional `rbac_roles` and `teams` |
| Access policy token | `access_policy` (its name) | `scopes`, `realms`, optional `allowed_subnets` |
| Created upstream per lease | token | identity and token |
| Deleted when the lease ends | token | identity (removes its token) |
| Access policy writes per lease ([documented limit](https://grafana.com/docs/grafana-cloud/learn-and-build/developer-resources/api-reference/cloud-api/): 600 an hour) | 2, so about 300 leases an hour | 3, so about 200 leases an hour |

The rate limit row covers access policy tokens only. Our tests suggest a fixed one-hour window for each parent. No limit is documented for service account calls through the Cloud API, and we did not load-test them.

Identities are always given by name, which is unique within the organisation (and region, for access policies). The engine looks up the ID each time it issues a token. Service account IDs are small integers that exist on every instance, so a stored ID could silently point at a different account, with different permissions, after a Grafana is rebuilt at the same URL. A name that is no longer there gives a clear error.

Creating an identity for each lease means roles hold no upstream state: editing a role never changes credentials already issued, and deleting one needs no upstream call.

### 3. Paths

| Path | Operations | Purpose |
| --- | --- | --- |
| `config` | read, write, delete | Parent credential and target |
| `config/check` | read | Try the parent credential now |
| `config/rotate-root` | write | Replace the parent token |
| `role/<name>` | read, write, delete | Define a role |
| `role/` | list | List roles |
| `creds/<name>` | read, write | Issue a credential |
| `data/creds/<name>` | read | The same, in the shape of a KV version 2 secret |
| `cleanup/` | list | Credentials that should be gone from Grafana and are not |
| `cleanup/retry` | write | Try those cleanups now |
| `cleanup/<name>` | delete | Dismiss one overdue cleanup after checking Grafana |
| `info`, `metrics` | read, unauthenticated | Build information and Prometheus metrics, as in the siblings |

**`config` fields.** `mode`; `url` (required in `grafana` mode, sub-paths allowed; defaults to `https://grafana.com/api` in `cloud` mode); `token`; `region` (`cloud` only, default for roles); `ca_cert` (PEM, for a private CA); `tls_min_version` (`1.3` by default, or `1.2` for a Grafana that cannot use 1.3); `parent_identity` and `parent_token_name` (optional, for rotation: the name of the service account or access policy that the parent token belongs to, and the token's own name); `verify_connection` (default true, not stored). A write changes only the fields it names. Changing `url` needs `token` in the same write, so that somebody who can write `config` cannot have the stored credential sent elsewhere. Writing `token` clears the two `parent_` fields unless the same write sets them. Reads never return `token`; they report whether it is set. A plain `http` URL is accepted with a warning.

With `verify_connection`, a write makes one read call: a service account search in `grafana` mode, an access policy list in `cloud` mode. A 401 or a connection failure refuses the write. A 403 is accepted with a warning, because a parent may legitimately hold only the other credential type's scopes. In `cloud` mode the call needs a region. Without one, the engine asks for a stack that does not exist, which needs no scope: the Cloud API answers 401 for a bad token and 409 for a good one. `config/check` makes the same call, and so does the periodic task about every ten minutes, and at its next run after a 401, for the gauge `parent_usable`. Set it to false to configure a mount before its Grafana is reachable.

**`role` fields.** `credential_type` (`service_account_token`, the default, or `access_policy_token`); the identity fields from section 2; `stack` and `allowed_stacks` (`cloud` mode, service account tokens only); `region` (access policy tokens, falls back to the config's); `ttl`; `max_ttl`. A write replaces the whole role, so a role can move from attach to create without leftovers. `ttl` defaults to one hour, and `max_ttl` to the same as `ttl`, so that a short lease never carries a long-lived token by accident. OpenBao's own default of 32 days would do that. Both are capped by the mount's maximum. A role is checked against the mode when written and again when used.

A Cloud service account role needs a fixed `stack` or a list of `allowed_stacks`. Only a role with a list lets the caller choose a stack, by exact slug. The role's `stack`, if set alongside the list, must be on it and supplies the default. Without a default the caller must choose. The engine resolves the choice before contacting Grafana and records it for cleanup, so later role edits cannot redirect revocation.

**`creds` response.** `token`, `token_id`, `token_name`, `credential_type`, `expires_at`, `identity_id`, plus `stack` or `region` where they apply, and where to use the token: `url` for a service account token; for an access policy token on exactly one stack, `stack_id` and the address and user name of its telemetry services. In `cloud` mode these come from the Cloud API at each request. If the parent may not see the stack (403, or a stack that is unknown), they are left out. Any other failure fails the request, so that a template never writes half a configuration by accident.

A request can give `ttl`, up to the role's `max_ttl`. It then replaces both `ttl` and `max_ttl` of the role, so the expiry in Grafana follows it and the lease cannot be renewed past it.

GET and POST on `creds/<name>` share validation, issuance and the response so clients can send parameters in a request body. The `update` capability alone therefore permits issuance by POST. The KV path stays read-only.

**`data/creds/`** is for clients that can only read KV version 2, which put `data/` in the path themselves. It issues the same credential under the same lease and nests the answer under `data` and `metadata`. The lease stays, so a client that renews leases needs nothing else. It does not cache: a client that polls gets a new credential each time. Sharing one between reads would mean storing an issued token and ending it without a lease. The path needs its own policy.

Requests with unknown fields get HTTP 400, as in the siblings.

### 4. Issuing a credential

Before it creates anything, the engine stores a **cleanup record**. The record says: "after time T, nothing with this name may exist here". It holds the name, the credential type, where to look (URL, stack or region, and the ID of an attached identity), and whether an identity is created. It stays until the engine has confirmed that the thing is gone, or until 30 days after both T and the token's expiry, unless an operator explicitly dismisses an overdue cleanup.

1.  Read config and role. Work out `ttl` and `max_ttl`, capped by the mount's maximum.
2.  Build a unique name, `obao-<role>-<random>`, using only `a-z`, `0-9`, `-` and `_`, which is what access policies allow. The role part is lower-cased, other characters become `-`, and it is cut to 64 characters. A mount can opt in to [`include_caller_in_name`](../reference/api.md#grafanacredsname) to help distinguish callers who share a role. The caller and role then share the existing length budget. Attribution is off by default because Grafana object names and OpenBao logs can expose the caller. It applies only to lease objects. Revocation and cleanup use the exact stored name, so changing the setting does not affect existing leases.
3.  For an attach role, look up the identity by name. Refuse if it is disabled, because Grafana would still make a token but not accept it. Then store the cleanup record, with T five minutes after the token's Grafana expiry. On a standby this write fails before anything exists in Grafana, and OpenBao forwards the request to the active node. The path also sets the SDK's `ForwardPerformanceStandby`, as the siblings do, so that a standby normally does not run it at all.
4.  Create the identity if the role says so, with the name from step 2. Assign its [RBAC roles and teams](existing-roles-and-teams.md#issuing), if any. Then create the token, with the same name and a Grafana expiry of now + `max_ttl` + one minute.
5.  Return the token under a lease that holds the record's key and the two TTLs.

If step 4 fails, the engine runs the cleanup at once, unless Grafana clearly refused the first create. Then nothing exists, and it only deletes the record. Otherwise a mount with a broken parent would collect a cleanup for every request. If Grafana clearly refused the create (a 4xx), a successful cleanup also deletes the record. If the outcome is unknown (a timeout, a lost connection, a 5xx), the record stays until T whatever the cleanup found, because Grafana may still finish the create. If the cleanup itself fails, it is queued for the next minute, as in section 5.

The extra minute covers the time between setting the token's expiry and starting the lease, so a lease renewed to its limit does not outlast its token. If an instance has a maximum token lifetime and refuses the request, the error passes on Grafana's message and says to lower `max_ttl`. The lease keeps the TTLs it was issued with, so renewing needs no call to Grafana and later role edits do not affect it.

### 5. Cleaning up

[Waiting cleanups](waiting-cleanups.md) extends this section.

There is one cleanup function, used by revocation, by a failed issue, and by the periodic task. It:

1.  looks for the recorded name: the identity if one was to be created, otherwise the token on the attached identity, expired tokens included;
2.  deletes what it finds;
3.  deletes the cleanup record.

Finding nothing counts as done only after a search that succeeded and read every page, compared by exact name. Tokens on an attached identity are looked up under the identity's recorded ID, so renaming the identity does not hide them, and the random part of the token name means a different account that now has the ID cannot match. An attached identity that is itself gone also counts as done, because its tokens went with it. Any other error, including a 404 from the search itself, is a failure.

**Revocation** runs it for the lease's record. If there is no record, the engine no longer tracks that cleanup. On failure, revocation returns an error so that OpenBao tries again. OpenBao gives up after six attempts over about ten minutes, which is shorter than one Cloud rate limit window. So the first failed revocation also stores a copy of the record that is due now, and keeps the original for OpenBao's own retries. The periodic task then tries every minute until the token is gone. A cleanup that succeeds deletes both. The lease that OpenBao gave up on stays listed as irrevocable, and the docs show how to clear it.

**The periodic task** runs about once a minute on the active node, for at most 45 seconds. It handles the records whose T has passed. Those that failed last go behind those not tried yet, and otherwise the oldest goes first. Keys start with T, so it reads only those. If a stack, a region or the instance fails in a way that would affect every call (no connection, 401, 403, 429, 5xx), the task leaves the rest of that target's records for the next run, so one broken stack does not hold up the others.

**If the target has changed.** Every record holds the URL it was made for, without a trailing slash. If the config is missing or has another URL, revocation releases the lease with a warning that names what was left, and stores the copy that is due now. The periodic task skips records for other URLs, and works again if the config points back. A config write that changes `url` returns a warning to revoke open leases first.

### 6. Rotating the parent

[Scheduled rotation](scheduled-rotation.md) extends this section. Where they differ, that document applies.

Requires `parent_identity` and `parent_token_name`. Under the lock that every config change takes:

1.  List the tokens of `parent_identity` and stop with an error if `parent_token_name` is not one of them. This catches a name that does not exist. It cannot catch the name of a different token of the same identity, which would then be deleted, so the docs tell the operator to check it.
2.  Store a cleanup record for the new token's name, with T ten minutes from now.
3.  Create the new token and check that it works, by using it to list the parent's own tokens. If the check fails, delete it with the old token and stop.
4.  In one config write, store the new token and its name, and move the old name, with the identity's ID, to a `retiring` entry. This is the moment of change.
5.  Delete the new token's cleanup record. Delete the old token, using the new one, and clear `retiring`.

The cleanup function never deletes the token that the config names as its parent, or the one in `retiring`, which has its own step. If the engine stops before step 4, the periodic task deletes the new token. If it stops after step 4, or deleting the old token fails, the periodic task deletes the old one while `retiring` is set. Writing a new `token` by hand does not disturb it. Reading `config` shows it as `retiring_token_name`. Another `config/rotate-root` deletes it first.

The new token has no expiry, even if the old one had, unless the operator sets `parent_ttl`. An expiry that passes unnoticed would stop the mount. A Grafana that enforces a maximum token lifetime refuses a token with no expiry, and the error names `parent_ttl`.

### 7. HTTP client

One small client on `net/http`, in this repository. The Cloud API and the instance offer the same service account paths and JSON, so the same functions serve both with a different base URL; access policies add six calls, and RBAC roles and teams five. The client:

*   accepts any 2xx, since the two routes return different success codes;
*   follows no redirects, so a parent credential is never sent elsewhere, and reports the target instead. The token of a helper account goes to the https address that the Cloud API gives for the stack;
*   gives each request ten seconds and does not retry. The caller can repeat a failed issue, and OpenBao and the periodic task repeat a failed delete;
*   makes one exception: a 400 for a token on a service account created a moment earlier is retried for up to three seconds, for a race that the [Terraform provider](https://github.com/grafana/terraform-provider-grafana) handles the same way;
*   does not wait on a 429. It returns an error with the `Retry-After` value;
*   puts Grafana's error message, never a credential, into errors.

### 8. Observability

`metrics` exposes counters for issue, revoke, periodic cleanup and rotate by credential type and outcome, a gauge of overdue cleanup records, and upstream requests by operation and status class. The repository has a dashboard and alert rules for them, and a test checks that both use only metrics that exist. Role names are not labels. Logs name objects by token name and ID, never by value.

## Alternatives Considered

### A: Use the generated clients
Grafana publishes [grafana-com-public-clients](https://github.com/grafana/grafana-com-public-clients) for the Cloud API, which the Terraform provider uses, and [grafana-openapi-client-go](https://github.com/grafana/grafana-openapi-client-go) for the instance API.

*   **Pros**: Public, Apache-2.0, maintained by Grafana.
*   **Cons**: Two libraries for one service account API, with different types and error handling, and many indirect dependencies in a security plugin.
*   **Reason for rejection**: The engine needs about a dozen simple calls, and one client runs the same service account code for OSS and Cloud.

### B: One access policy per role, kept in step by the engine
*   **Pros**: Two access policy writes per lease instead of three.
*   **Cons**: Editing a role changes tokens already issued. The engine must repair drift, and must decide what deleting a role does to open leases.
*   **Variant**: name the policy after a hash of its contents and never edit it. This removes the drift problem, but adds garbage collection of unused policies that must not race with issuing.
*   **Reason for rejection**: Anyone who needs the higher rate can create the policy once and attach to it. The variant can be added later without changing the API.

### C: Separate plugins for OSS and Cloud
*   **Reason for rejection**: Both would contain the service account code, and a Cloud user would need both. In the default mode OSS users need no Cloud settings.

### D: Several named connections in one mount
*   **Reason for rejection**: OpenBao mounts already do this, with separate ACLs and settings.

### E: Periodic sweep by name prefix
*   **Pros**: Needs no records. Also finds leftovers from a deleted mount.
*   **Cons**: Two mounts, or two OpenBao servers, on one organisation share the prefix and could delete each other's live credentials. It needs a list of stacks and regions to search.
*   **Reason for rejection**: The cleanup record names exactly what to look for.

### F: OpenBao's write-ahead log (`framework.PutWAL`)
*   **Pros**: Built in.
*   **Cons**: The entry has to be deleted before the credential is returned. A crash just after that, or a revocation that OpenBao gave up on, leaves an identity nobody remembers.
*   **Reason for rejection**: A record that lives as long as the credential costs the same number of storage writes and covers both cases.

### G: Expire access policy tokens at `ttl` and extend them on renewal
*   **Pros**: Access policy tokens can be extended. If OpenBao is down, the token would stop at `ttl`, not `max_ttl`.
*   **Cons**: Each renewal needs Grafana to be up and may count against the rate limit. Service account tokens cannot be extended, so the two types would behave differently.
*   **Reason for rejection**: The default already sets `max_ttl` equal to `ttl`. Only operators who ask for longer renewal accept the longer exposure.

## Risks and Mitigations

| Risk | Mitigation or decision |
| --- | --- |
| **Role writers hold the parent's authority.** Tests against a live organisation on 2026-12-22 showed that a parent with only `accesspolicies` scopes can create policies with scopes it does not hold | Accepted. The docs give ACL examples and the smallest parent for each use. They recommend a stack realm, which was shown to hold: a stack-realm parent was refused an organisation-realm policy |
| **A credential can escape its lease.** One with `accesspolicies:write`, or a service account that can manage service accounts (such as Admin), can create credentials that OpenBao does not know about | Writing a role with such `scopes` or `basic_role` returns a warning. Attached identities, RBAC roles and teams are not checked. The docs say so |
| **The parent is long-lived** | Each mount stores one parent, seal-wrapped, never returned, and it can be rotated |
| **The Cloud rate limit.** Issuing and deleting share 600 access policy writes an hour, so a caller in a loop can delay revocation | Attached policies need one write fewer. Delayed revocations are retried every minute. The docs show an OpenBao rate limit quota on `creds/`. No share is reserved for deletes |
| **Leftovers when the mount goes away**: it is disabled by force or while Grafana is unreachable, or the parent stays broken for 30 days | The token expires. An expired token on an attached identity, or an identity with no working token, can remain. The docs show how to find both by the `obao-` prefix |
| **The parent is replaced by one from another organisation, or by one that sees less.** The engine cannot tell this from "already deleted", so revocation reports success and the token works until it expires | Documented: use a new mount for another organisation, and revoke open leases before reducing the parent's rights |
| **Unauthenticated `info` and `metrics`** | They show the version and counts, never names |

## Rollout

New repository, first release `v0.1.0` through release-please. The API may change before `v1.0.0`.

## Future Improvements

*   A mount-level list of scopes and basic roles that roles may grant.

## Detailed Implementation Plan

Module `github.com/rknightion/openbao-plugin-secrets-grafana`, root package `grafanasecrets`, Apache-2.0. Go 1.27.5. Direct dependencies: `openbao/sdk/v2` and `openbao/api/v2` v2.7.1, `hashicorp/go-hclog`, `prometheus/client_golang`, `prometheus/common`. Integration tests target OpenBao 2.7.3 and Grafana OSS 13.4.1.

### Contract 1: upstream calls (`client.go`)

Every write to the Cloud API sends a random `x-request-id`. Every access policy call sends `region`. SA is `{url}/api/serviceaccounts` in `grafana` mode and `{url}/instances/{stack}/api/serviceaccounts` in `cloud` mode. `{address}` is `{url}` in `grafana` mode, and in `cloud` mode the address that "Find stack" returns.

| Operation | Request | Used from the response |
| --- | --- | --- |
| Find account | GET SA`/search?query={name}&perpage=100&page=N`, until `totalCount` is read | `serviceAccounts[].id`, `.name`, exact match |
| Create account | POST SA `{name, role, isDisabled:false}` | `id` |
| Delete account | DELETE SA`/{id}` | |
| List account tokens | GET SA`/{id}/tokens` (not paged, includes expired) | `[].id`, `.name` |
| Create account token | POST SA`/{id}/tokens` `{name, secondsToLive}` (0 is no expiry) | `id`, `key` |
| Delete account token | DELETE SA`/{id}/tokens/{tokenId}` | |
| Find stack | GET `{url}/instances/{stack}` (slug or ID; an unknown one gives 409) | `id`; `url`, which must be https for a helper; `hmInstanceProm`, `hlInstance`, `htInstance`, `hpInstance` and `agentManagementInstance`, each with `Id` and `Url` |
| Find stack connections | GET `{url}/instances/{id}/connections` | `otlpHttpUrl` |
| Find RBAC roles | GET `{address}/api/access-control/roles?delegatable=true` | `[].uid`, `.name`, exact match. 404 means none |
| Find team | GET `{address}/api/teams/search?name={name}` | `teams[].id`, `.name`, exact match |
| Set RBAC roles | PUT `{address}/api/access-control/users/{accountId}/roles` `{roleUids}` | |
| Join team | POST `{address}/api/teams/{id}/members` `{userId}` | |
| Find policy | GET `{url}/v1/accesspolicies?name={name}&pageSize=500` | `items[].id`, `.name`, exact match |
| Create policy | POST `{url}/v1/accesspolicies` `{name, displayName, scopes, realms, conditions.allowedSubnets}` | `id` |
| Delete policy | DELETE `{url}/v1/accesspolicies/{id}` | |
| List policy tokens | GET `{url}/v1/tokens?accessPolicyId={id}&includeExpired=true&pageSize=500` | `items[].id`, `.name` |
| Create policy token | POST `{url}/v1/tokens` `{accessPolicyId, name, displayName, expiresAt}` | `id`, `token` |
| Delete policy token | DELETE `{url}/v1/tokens/{id}` | |

Cloud lists follow `metadata.pagination.pageCursor` while `nextPage` is set. A DELETE that returns 404 succeeded. A 400 from "create account token" is tried again after one second, at most three times, only for an account created in the same request.

### Contract 2: storage

| Key | JSON |
| --- | --- |
| `config` | `mode, url, token, region, ca_cert, tls_min_version, parent_identity, parent_token_name, retiring{token_name, identity_id, region, delete_after}, rotation_period, parent_ttl, rotation_clock_start, parent_expires_at, expiry_checked, include_caller_in_name` |
| `role/<name>` | the role fields; durations in seconds |
| `cleanup/<due>-<name>` | `name, due, type, url, stack, region, identity_id, linked_key, token_expires_at` |

`<due>` is Unix seconds, zero-padded to 12 digits so that keys sort by time. An empty `identity_id` means the identity was to be created. The first failed revocation writes the copy, due now, with `linked_key` set to the original, then sets `linked_key` on the original. A record that already has a `linked_key` gets no second copy. A successful cleanup deletes the record and its `linked_key`. The 30 days run from the latest of `due`, the `due` of `linked_key`, and `token_expires_at`.

The lease's internal data holds `cleanup_key`, `ttl_seconds` and `max_ttl_seconds`.

### Contract 3: rules and errors

*   Role names match OpenBao's `GenericNameRegex`. Stacks match `^[a-z0-9][a-z0-9-]*$`. The random part of a name is 12 lower-case base-32 characters.
*   `basic_role` is exactly None, Viewer, Editor or Admin. `rbac_roles` (at most 20) and `teams` (at most 10) need it. `scopes` and `allowed_subnets` are comma-separated or lists. `realms` is a JSON list, or a string holding one, of `{type, identifier, labelPolicies:[{selector}]}`; `type` is `org` or `stack`, `identifier` is digits or, for a stack, its slug. The role keeps the slug, and each request looks up the ID, like every other name. Creating a policy needs at least one scope and one realm.
*   A `ttl` above `max_ttl` is refused if both are given. If only `max_ttl` is given, `ttl` is the smaller of it and one hour.
*   Escape warnings: scopes `accesspolicies:write` or `stack-service-accounts:write`; basic role `Admin`.
*   A role without a region in itself or in the config is refused when written and when used.
*   Bad input, an unknown role or a missing config gives 400. An upstream 429 gives 429. Any other upstream failure gives 502 with the operation, status and Grafana's message.
*   The immediate cleanup after a failure runs in its own context with a 30-second limit, because the request's may have ended.
*   A `sync.Mutex` covers every change to `config`. Issuing, revoking and cleaning up only read the config and take no lock.

### Contract 4: metrics

One registry for each mount. Prefix `openbao_grafana_`.

| Metric | Labels |
| --- | --- |
| `issue_total`, `revoke_total`, `cleanup_total` | `type`: the credential type. `outcome`: `success`, `rate_limited`, `skipped`, `error` |
| `rotate_total` | `outcome` |
| `upstream_requests_total` | `operation` (the names in Contract 1), `status`: `2xx`, `3xx`, `4xx`, `429`, `5xx`, `error` |
| `cleanup_overdue` (gauge) | none; names with a due record left after the last run or dismissal, skipped ones included. A record and its copy count once |
| `parent_retirement_overdue` (gauge) | none; 1 if the last cleanup run left a previous parent due for deletion, otherwise 0. The cleanup list marks a pending parent with `retiring_parent`, separately from the overdue cleanup count |
| `parent_usable` (gauge) | none; 1 or 0, from the last check. A `grafana` parent that may not read service accounts counts as 0. Absent until the first check |
| `parent_rotation_due_timestamp_seconds`, `parent_expiry_timestamp_seconds` (gauges) | none; absent when they do not apply |
| `build_info` | `version`, `revision` |

`info` returns `project_name`, `project_docs`, `build_version` and `build_revision`. The binary takes `-X main.version` and `-X main.commit`, and `--version` prints `openbao-plugin-secrets-grafana <version> (commit <sha>)`.

### Phases

Each phase ends with the named command passing.

1.  **Module and shell.** `go.mod`, `go.sum`, `backend.go`, `fields.go`, `path_info.go`, `path_metrics.go`, `metrics.go`, `cmd/openbao-plugin-secrets-grafana/main.go`, `justfile`, `.golangci.yml`, `.gitignore`, `LICENSE`, `NOTICE`. `just check`.
2.  **Client.** `client.go`, `client_test.go`, and `fake_test.go`: an `httptest` server that keeps accounts, policies and tokens in memory, uses each route's real status codes, pages its lists, enforces unique names, and can be told to fail, delay or rate-limit an operation. `just check`.
3.  **Config and roles.** `path_config.go`, `path_roles.go` and their tests. `just check`.
4.  **Issue, revoke, clean up.** `path_creds.go`, `secret_token.go`, `cleanup.go` and their tests. `just check`.
5.  **Rotation.** `path_rotate_root.go` and its test. `just check`.
6.  **Real servers.** `integration/openbao_test.go`, `acceptance_test.go`. `just test-integration`.
7.  **Packaging and docs.** `Containerfile`; workflows `ci.yml`, `publish.yml`, `release-please.yml`, `auto-rc.yml`, `arm-automerge.yml`, `actionlint.yml`, `codeql.yml`, `dependency-review.yml`, `ghcr-cleanup.yml`, `pr-metadata.yml`, `scorecard.yml`, `trigger-docs-sync.yml`; `renovate.json`, `release-please-config.json`, `.release-please-manifest.json`, `docs.toml`; `README.md`, `AGENTS.md`, `CLAUDE.md`; `docs/index.md`, `installation.md`, `quickstart-oss.md`, `quickstart-cloud.md`, `security.md`, `operations.md`, `reference/api.md`. `just image`.

Go code comes from this design, except `fields.go`, which is adapted from the Apache-2.0 GitHub sibling and credited in `NOTICE`. No Go code comes from the BSD-3-Clause Cloudflare sibling. Its workflows and `justfile` were written by this project's author and are reused under Apache-2.0. The licence label and file name change in `Containerfile` and `publish.yml`.

### Tests and what they must show

| Case | Result |
| --- | --- |
| Each create or attach role, both types, both modes | Expiry is `max_ttl` plus one minute. Revoking leaves nothing upstream and no record |
| The record cannot be written | No upstream call |
| A create is refused with 4xx | Error to the caller, nothing upstream, no record |
| A create times out and then finishes | Error to the caller; the record stays; the periodic task at T removes the object |
| Revoke gets a 429 | Error, one copy after several tries; the periodic task removes the token, both records go |
| One stack fails, another is healthy | The healthy stack's records are done in the same run |
| The URL changes, then changes back | Lease released with a warning; no upstream call; cleaned after the change back |
| A record is 30 days overdue | Dropped with a warning |
| An attached account is renamed, deleted, or rebuilt with another ID | Issue refuses a missing name; cleanup still finds a renamed account's token and never deletes another's |
| Two pages of near-matching names | Only the exact name is touched |
| Rotation stops after each step, then the periodic task runs | Exactly one parent token remains, and it is the one in the config |
| A redirect | Refused; the parent token is not sent on |
| Any error or log line | Holds no token |

**Integration.** `just test-integration` starts `grafana/grafana:13.4.1` on a free local port, waits for `/api/health`, and passes `GRAFANA_URL` and `GRAFANA_ADMIN_PASSWORD`. The test makes its own parent account with basic auth, registers the compiled plugin in a `bao` dev server, and runs CUJ 1, 2 and 5. A parent with the Viewer role gets an error that includes 403.

**Acceptance.** Needs `OPENBAO_ACC=1`, `GRAFANA_CLOUD_TOKEN` and `GRAFANA_CLOUD_STACK`, run by hand. It uses that token only to create a parent of its own in the stack's realm, runs CUJ 3, 4 and 5 with that parent, and deletes everything it made. The operator's own token is never rotated.
