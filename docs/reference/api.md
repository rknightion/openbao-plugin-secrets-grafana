---
description: Every path, field and response of openbao-plugin-secrets-grafana.
kind: reference
reader: operator
---

# API reference

Paths are shown for a mount at `grafana`. A request with an unknown field gets HTTP 400.

## `grafana/config`

Read, write or delete. A write changes only the fields it names.

| Field | Default | Meaning |
| --- | --- | --- |
| `mode` | `grafana` | `grafana` or `cloud`. Fixed once `config` exists |
| `url` | `https://grafana.com/api` in `cloud` mode | Address of Grafana. Required in `grafana` mode. A path such as `https://example.com/grafana` is fine. Changing it needs `token` in the same write |
| `token` | required | The parent credential. Never returned; reads show `token_set` |
| `region` | | `cloud` only. Region of access policies for roles that do not set one, and for rotation |
| `ca_cert` | the system's | PEM certificates to trust, for a private CA |
| `tls_min_version` | `1.3` | Set `1.2` only for a Grafana that cannot use TLS 1.3 |
| `parent_identity` | | Name of the service account or access policy that the parent token belongs to. For rotation |
| `parent_token_name` | | Name of the parent token itself. For rotation |
| `rotation_period` | `0` | Replace the parent token when it has been in use this long. `0` is off. At least `1h` |
| `parent_ttl` | `0` | Expiry of the parent tokens that the engine creates. `0` is none. At least `1h`, and at least twice `rotation_period` |
| `include_caller_in_name` | `false` | Include part of the OpenBao caller's display name in new lease token names and identities created for the lease. See [`creds`](#grafanacredsname) for what it exposes |
| `verify_connection` | `true` | Try the credential, and look up `parent_token_name`, before storing them. Not stored |

Writing `token` clears `parent_identity` and `parent_token_name` unless the same write sets them. The engine warns if a previous parent token is still awaiting deletion. `rotation_period` needs both names, and `region` in `cloud` mode.

Reads also show:

| Field | Meaning |
| --- | --- |
| `rotation_clock_start` | When `rotation_period` began to count: when the parent was written or created, a name changed, or the schedule was turned on |
| `parent_expires_at` | When the parent token expires, if the engine knows that it does |
| `retiring_token_name` | An old parent token that is still to be deleted |

## `grafana/config/check`

Read. Tries the parent credential in Grafana now, and fails if it is not usable.

| Field | Meaning |
| --- | --- |
| `usable` | Always `true`: Grafana accepts the parent. Otherwise the request fails with the reason. This does not check every permission |
| `parent_expires_at` | When the parent token expires, if the engine knows that it does |
| `rotation_due` | When the engine will replace it, with `rotation_period` |
| `retiring_token_name` | The previous parent token awaiting deletion, including during the scheduled grace period |

In `cloud` mode, a 403 when reading access policies means the parent cannot read policies in that region. Roles using an existing policy, cleanup of created policies and parent rotation will fail without read access. The check does not test whether the parent can issue tokens for new policies or service accounts. Without `region`, the check does not test access policy read permission. These warnings can also appear when writing `config` with `verify_connection`. A separate warning says if the parent cannot be rotated.

## `grafana/config/rotate-root`

Write, with no fields. Creates a new token for `parent_identity`, stores it, and deletes `parent_token_name`. The new token expires after `parent_ttl`, if that is set. Returns the new `parent_token_name`. See [Rotate the parent](../operations.md#rotate-the-parent).

## `grafana/role/<name>`

Read, write or delete. List with `grafana/role`. A write replaces the whole role. Changing or deleting a role does not affect credentials already issued.

| Field | Default | Meaning |
| --- | --- | --- |
| `credential_type` | `service_account_token` | Or `access_policy_token`, in `cloud` mode |
| `ttl` | `1h`, or `max_ttl` if that is shorter | Lease length |
| `max_ttl` | the same as `ttl` | Longest total life, renewals included. The token's expiry in Grafana is this plus one minute |

The mount's maximum lease length caps both times.

For `service_account_token`, give exactly one of the first two:

| Field | Meaning |
| --- | --- |
| `service_account` | Name of an existing service account |
| `basic_role` | Create one for each lease, with the role `None`, `Viewer`, `Editor` or `Admin` |
| `rbac_roles` | With `basic_role`: names of up to 20 existing RBAC roles to give it, such as `fixed:reports:reader`. Not in Grafana OSS |
| `teams` | With `basic_role`: names of up to 10 existing teams that it joins. Issuing then takes about six seconds longer |
| `stack` | Default stack slug. Required in `cloud` mode unless you set `allowed_stacks`. Refused in `grafana` mode |
| `allowed_stacks` | Stack slugs callers may choose in `cloud` mode, as a list or separated by commas. Include the default `stack` if you set one |

For `access_policy_token`, give `access_policy`, or both `scopes` and `realms`:

| Field | Meaning |
| --- | --- |
| `access_policy` | Name of an existing access policy |
| `scopes` | Create a policy for each lease with these scopes, such as `metrics:write,logs:write` |
| `realms` | JSON list of what the created policy covers, such as `[{"type":"stack","identifier":"123456"}]`. `type` is `stack` or `org`. `identifier` is the numeric ID, or for a stack also its slug, such as `example`. A realm can have `labelPolicies`, such as `[{"selector":"{env=\"dev\"}"}]` |
| `allowed_subnets` | Networks that may use the created policy, such as `192.0.2.0/24` |
| `region` | Region of the policy. Falls back to the one in `config` |

A name that contains a comma needs a list in a JSON request body: `bao write grafana/role/ci - <<< '{"basic_role":"None","teams":["Dev, Ops"]}'`

## `grafana/creds/<name>`

Read (GET) or write (POST). Both accept the same fields and issue a new credential under a renewable lease. Grant `read` for GET or `update` for POST. Anyone with `update` on this path can issue credentials even without `read`.

To send parameters in the request body, use `bao write grafana/creds/ci ttl=5m`.

For a Cloud service account role with `allowed_stacks`, choose a listed stack: `bao read grafana/creds/ci stack=example`. If the role has no default `stack`, you must choose one. If you omit a required stack or choose one outside the list, the error shows the allowed stacks in sorted order. Roles without `allowed_stacks` refuse a `stack` parameter, even if it matches their fixed stack.

Give `ttl` for a shorter credential: `bao read grafana/creds/ci ttl=5m`. It can be up to the role's `max_ttl`. The token's expiry in Grafana follows it, and the lease cannot be renewed past it.

| Field | Meaning |
| --- | --- |
| `token` | The credential |
| `token_id`, `token_name` | The token in Grafana. Names are `obao-<role>-<random>` by default |
| `identity_id` | ID of the service account or access policy |
| `credential_type` | As in the role |
| `expires_at` | When the token expires in Grafana if nothing deletes it first |
| `stack` or `region` | Where it lives, in `cloud` mode |
| `url` | For a service account token: the address of its Grafana |

If `include_caller_in_name` is on and OpenBao supplies a display name, lease names use `obao-<role>-<caller>-<random>`. The caller part is lower-cased, uses only `a-z`, `0-9`, `-` and `_`, and is cut to 32 characters. Other characters become `-`. A long role part is shortened to keep the whole name within 82 characters. The caller part is visible in Grafana object names and can appear in OpenBao logs and cleanup output. Leave this off if display names contain private data. Parent and helper names do not change.

An access policy token that covers exactly one stack comes with what a collector needs to use it:

| Field | Meaning |
| --- | --- |
| `stack_id` | Numeric ID of the stack |
| `otlp_url`, `otlp_username` | For OpenTelemetry. The URL is what `OTEL_EXPORTER_OTLP_ENDPOINT` takes |
| `prometheus_url`, `prometheus_username` | Base address, without a path such as `/api/prom/push` |
| `loki_url`, `loki_username` | The same, without `/loki/api/v1/push` |
| `tempo_url`, `tempo_username` | |
| `pyroscope_url`, `pyroscope_username` | |
| `fleet_management_url`, `fleet_management_username` | |

The user names are for basic authentication, with the token as the password. In `cloud` mode, `url` and these fields need `stacks:read` on the parent. Without it, they are left out.

| Error | Cause |
| --- | --- |
| 400 | No such role, no config, or a named identity does not exist |
| 429 | Grafana's rate limit. The message says how long to wait, if Grafana does |
| 502 | Grafana refused or failed. The message holds its status and reason |

## `grafana/data/creds/<name>`

Read. The same as `grafana/creds/<name>`, in the shape of a KV version 2 secret, for clients that cannot read anything else. Such a client puts `data/` in the path itself: tell it that the mount is `grafana` and the secret is `creds/<name>`.

The fields above are under `data`. `metadata` holds `created_time` and a `version` that is the time of the read in Unix seconds. Asking for a `version` gives a 400, because there are no old ones.

It is a workaround, not a KV store:

- Every read issues a new credential. Use it only with a client that renews the lease in the answer and reads again when the lease ends. One that ignores the lease loses its credential after `ttl`, and one that reads on a timer leaves a trail of credentials.
- It needs its own policy: access to `grafana/creds/ci` does not give access to `grafana/data/creds/ci`.

Grafana Alloy 1.23 is a client that works. See [Give Alloy a credential](../quickstart-cloud.md#give-alloy-a-credential).

## `grafana/cleanup`

List. Shows up to 1000 overdue cleanups, oldest first. It also lists a previous parent token awaiting deletion, marked `retiring_parent: true`, even during the scheduled grace period. You cannot dismiss a parent retirement.

For overdue cleanups, use `bao list -detailed grafana/cleanup` for the details:

| Field | Meaning |
| --- | --- |
| `credential_type`, `url`, `stack`, `region` | Where it is |
| `overdue_since` | When it should have been deleted |
| `token_expires_at` | When Grafana stops accepting the token. If this is missing, assume that the token still works |
| `gives_up_at` | When the engine stops trying |
| `attempts`, `last_attempt`, `last_error` | What this OpenBao node has tried since it started |
| `skipped_because` | Why the last run did not try it |

## `grafana/cleanup/retry`

Write, with no fields. Tries them all now, for at most 45 seconds.

| Field | Meaning |
| --- | --- |
| `cleaned`, `remaining`, `skipped` | How many were finished, how many are left, and how many of those were not tried |
| `errors` | Up to ten different errors, each under one name that had it |
| `gave_up` | What the engine stopped tracking in this run. Look for it in Grafana by hand |
| `retiring_token_name` | The old parent token, if it is still there |

HTTP 409 means that a run is already going on.

## `grafana/cleanup/<name>`

Delete, with no fields. Requires the OpenBao `delete` capability on this path. [Check Grafana first](../operations.md#dismiss-one-overdue-cleanup).

HTTP 404 means the name has no overdue cleanup, including when its record is not yet due. If a cleanup run is in progress, HTTP 409 means to try again later.

## `grafana/info` and `grafana/metrics`

Read, without an OpenBao token. `info` returns `project_name`, `project_docs`, `build_version` and `build_revision`. For `metrics`, see [Metrics](metrics.md).
