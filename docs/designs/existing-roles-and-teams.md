---
description: The design of giving existing RBAC roles and teams to the service accounts that openbao-plugin-secrets-grafana creates.
kind: design
reader: contributor
design_status: built
---

# Existing RBAC roles and teams for created service accounts

This page records a design. For how to give a role existing teams and RBAC roles today, see the [role fields](../reference/api.md#grafanarolename) and [what the parent needs](../security.md#the-parent-credential).

*   **Author:** Rob Knight
*   **Review:** Approved by a non-interactive EGM design review
*   **Date:** 2026-12-22

## Overview

A role that creates a service account for each lease can give it only a basic role: None, Viewer, Editor or Admin. This design lets the role also name RBAC roles and teams that already exist in Grafana. The engine assigns them. It never creates or changes a role or a team.

It extends sections 2 and 4 of the [engine design](grafana-secrets-engine.md) and replaces two of its statements: the non-goal "No assignment of fixed or custom RBAC roles, teams or folder permissions" (folder permissions stay out), and "The parent never needs a credential for the stack itself".
## Terms

*   **Role** alone means a role in this engine (`role/<name>`). An **RBAC role** is a role in Grafana, such as `fixed:reports:reader` or `custom:ci`. RBAC roles need Grafana Enterprise or Cloud.
*   **Team**: a group in any Grafana edition. Its members get the team's folder permissions and, where RBAC exists, the team's RBAC roles.
*   **Stack**: one Grafana in Grafana Cloud. In `cloud` mode each role names its stack, so one mount can serve several.
*   **Mode**: a mount in `grafana` mode talks to one Grafana with a service account token. In `cloud` mode it talks to the Grafana Cloud API with an access policy token. In both modes, the mount's stored token is the **parent**.
*   **Cleanup record**: written before an object is created in Grafana, so that the engine can delete the object later, even after a crash. The periodic task, about once a minute, deletes what is overdue.

## Problem

"Edit dashboards in this one folder" cannot be said with a basic role. Today the operator makes a service account by hand, gives it permissions, and has the role issue tokens for it. That works, but every job then shares one account, so Grafana's logs do not tell them apart.

## Goals

*   **G1**: a created service account can have RBAC roles and teams that exist already.
*   **G2**: on OSS, which has no RBAC roles, teams work.
*   **G3**: in `cloud` mode it works with no standing credential for the stack.
*   **G4**: every assignment has succeeded before the token exists, and a role with teams returns it no sooner than six seconds after the last join.

Not goals: defining RBAC roles, setting folder permissions, or changing an existing service account.

## Design

### Settings

Two new fields on a role, allowed only with `basic_role`:

| Field | Meaning |
| --- | --- |
| `rbac_roles` | Names of RBAC roles, such as `fixed:reports:reader,custom:ci`. At most 20 |
| `teams` | Names of teams. At most 10 |

Duplicates are removed. A name with a comma needs a list in a JSON request body, because the command line form is split at commas.

```sh
bao write grafana/role/dashboards basic_role=None teams=ci-dashboards ttl=15m
```

They are names, like every other reference in the engine, and are looked up for each lease. If one is not found, the request fails with a 400, and no account or token is left for the lease. The message says "does not exist, or the parent lacks permission to see or grant it", because Grafana hides RBAC roles that the caller cannot grant. On OSS, `rbac_roles` fails with a 400 that says this Grafana has no RBAC roles. If Grafana refuses an assignment, the request fails with a 502 and Grafana's message, like other upstream failures.

### Issuing

The account must have everything before its token exists, so that a failure half way never gives anybody a token with the wrong permissions:

1.  Look up the RBAC roles and teams.
2.  Store the cleanup record and create the account, as now.
3.  Set the RBAC roles in one call. Join each team.
4.  Create the token, as now.
5.  If the role has teams, wait until six seconds after the last join.

In tests on Cloud, an RBAC role applied at once. A new team membership did not: on Grafana OSS 13.4.1 it applied 5.0 to 5.3 seconds after joining in all 18 tries, and on Cloud between 0.1 and 5.3 seconds in 18 tries. All 8 first calls made six seconds after joining worked. Hence the wait. If the request is cancelled during the wait, that is a failed issue, and the account is deleted. These steps, the wait included, count towards the engine's existing limit of 60 seconds for issuing (`issueTimeout`).

Deleting the account at the end of the lease removes its memberships and assignments, so nothing else needs cleaning up.

### Cloud mode: a helper account

The Cloud API forwards only service account calls to a stack. RBAC roles and teams have to be set at the stack's own address, which does not accept the parent. So in `cloud` mode, a role with `rbac_roles` or `teams` uses a helper. The sequence around the steps of "Issuing" is:

1.  Ask the Cloud API for the stack's address. This needs `stacks:read` on the parent.
2.  Store a cleanup record for the helper, due in ten minutes. Through the Cloud API, create the helper, a service account with the Admin basic role, and a token for it that expires in ten minutes.
3.  At the stack, with the helper's token: look up the RBAC roles and teams.
4.  Through the Cloud API: store the cleanup record of the lease and create its account.
5.  At the stack, with the helper's token: set the RBAC roles and join the teams.
6.  Through the Cloud API: delete the helper. This happens after a failure in steps 2 to 5 too. If the deletion fails, the cleanup record is made due now, and the periodic task tries every minute. The request carries on. If creating the helper had an unknown outcome, such as a timeout, the record stays until it is due, like that of a lease, because Grafana may still finish the call.
7.  Through the Cloud API: create the token of the lease. Then wait, if the role has teams.

From the times we measured for each call, the helper should live one to two seconds. Its name is `obao_helper-` and 12 random characters, so an audit or alert rule on the stack can recognise it. No lease can have such a name: those start with `obao-`. It gives the parent no new power: `stack-service-accounts:write` can already create an Admin account.

OpenBao must now reach the stack's own address, not only `grafana.com`. Only roles with the new fields need that. The mount's `ca_cert` and `tls_min_version` apply to both addresses.

### Who may grant what

Whoever can write `role/` in OpenBao decides what is granted. How far Grafana limits that depends on the parent:

| | `grafana` mode, limited parent | `grafana` mode, Admin parent, and `cloud` mode |
| --- | --- | --- |
| RBAC roles | Only roles whose permissions the parent has itself | Any that Admin can grant. On Cloud that was 323 of 340 |
| Teams | **Any team it may add members to**, even one with permissions the parent lacks | Any |

On OSS the parent is always Admin, because OSS has no finer permissions to give it. A limited parent needs these permissions, besides those for service accounts:

| Field | Permissions |
| --- | --- |
| `teams` | `teams:read` and `teams.permissions:write`, on `teams:*`, or on `teams:id:<id>` for chosen teams. We tested both: other teams then cannot be found or joined |
| `rbac_roles` | `roles:read` on `roles:*`; `users.roles:add` and `users.roles:remove` on `permissions:type:delegate` |

An RBAC role or team may allow its holder to create service accounts, which would outlive the lease. The engine does not check for that, as it does not for an existing service account. The docs will say so.

## Alternatives considered

*   **Offer the fields only in `grafana` mode.** No helper. But one `cloud` mount serves many stacks, and each stack would then need its own mount and its own parent to create, store and rotate. For a single stack, a `grafana` mount with a limited parent can grant less than a `cloud` mount, and the docs will recommend it where that matters.
*   **Keep one helper for each stack, for good or for ten minutes.** Saves about a second for each lease, but an Admin credential then stays around, and requests must share it safely.
*   **Set folder permissions directly.** Needs a permission language in the role. A team says the same, and is managed where people look.
*   **RBAC roles by uid.** Survives renaming, but is unreadable, and custom roles have a different uid on each stack.
*   **Return at once, or test the token until it works, in place of the wait.** The first makes the first call of every job fail. The second is not possible in general, because the engine does not know what the team allows.

## Risks

| Risk | Mitigation or decision |
| --- | --- |
| The wait is based on measurement, not on a documented limit | A slower Grafana gives a 403 on the first call. The docs will say so, and that an existing service account has no such delay |
| Someone changes the team or RBAC role during a lease | Accepted: the change applies to live credentials |
| A role hands out more than its author has in Grafana, through a team | Accepted, and shown in the table above. The docs will say to restrict writes to `role/`, and with a limited parent to name the teams it may add members to |
| An RBAC role or team lets its holder create accounts that outlive the lease | Accepted, as for existing service accounts. The docs will say to look for `serviceaccounts:*` permissions |
| OpenBao stops while a helper exists | The helper's token expires in ten minutes. The account is deleted by the periodic task after that |
| The helper's Admin token goes to an address that the Cloud API returned | It must be https, redirects are not followed, and only the Cloud API that already holds the parent can name it |
| Each lease makes and deletes an Admin account, which an alert on the stack may notice | The name prefix lets the rule leave it out. An operator who does not want this can point a role at an existing service account |
| More calls for each lease | Issuing for one team takes 4 calls in `grafana` mode and 9 in `cloud` mode, in place of 2. The largest `cloud` role takes 29, which at the measured 0.1 to 0.3 seconds each is under 10 seconds, plus the wait. If the 60 seconds run out, the request fails and is cleaned up. No limit for service account calls through the Cloud API is documented, and we did not look for one; OpenBao rate limit quotas on `creds/` can hold a mount back |
| Self-managed Grafana Enterprise is not tested | It has the same API as Cloud. The docs will say that it is untested |

## Detailed Implementation Plan

This is built after the designs for scheduled rotation and waiting cleanups. Files are changed unless marked new. Each phase ends with the named command passing.

**Phase 1: client calls.** `just check`

*   `client.go`, on a stack or instance unless noted. The first column is also the value of the metric label `operation`:

    | Operation | Request | Used from the response |
    | --- | --- | --- |
    | `find_stack` (Cloud API) | GET `/instances/{stack}` | `url`, which must be https |
    | `find_rbac_roles` | GET `/api/access-control/roles?delegatable=true` | `[].uid`, `.name`, exact match. A 404 means no RBAC |
    | `find_team` | GET `/api/teams/search?name={name}` | `teams[].id`, `.name`, exact match |
    | `set_rbac_roles` | PUT `/api/access-control/users/{accountID}/roles` `{roleUids}` | |
    | `join_team` | POST `/api/teams/{id}/members` `{userId}`, a JSON number | |

*   `fake_test.go`: teams, RBAC roles, and a second server for the stack's own address, with TLS, whose certificate the test gives as `ca_cert`. The fake refuses the parent at that address, and gives 404 for team and RBAC paths under `/instances/{stack}`, as the real ones do.

**Phase 2: `grafana` mode.** `just check`

*   `path_roles.go`: `rbac_roles` and `teams` (`TypeCommaStringSlice`), stored under those names, returned when the role is read, and added to `accountFields`, so that access policy roles refuse them. Remove duplicates, then refuse them, with a 400, without `basic_role` and above the limits. In this phase, `cloud` mode refuses them too.
*   `grants.go` (new): `lookUp(ctx, c, r) (*grants, error)` finds uids and team IDs, and `assign(ctx, c, accountID, g) error` sets and joins.
*   `path_creds.go`: `issue` looks up before it stores the cleanup record. `create` assigns between creating the account and its token. `issue` waits after `create`, and a cancelled wait goes to `undo`.
*   `backend.go`: `teamWait`, six seconds. `backend_test.go`: the test mount sets it to a few milliseconds.
*   Tests. `path_roles_test.go`: each field without `basic_role` and on an access policy role; 20 and 21 RBAC roles; 10 and 11 teams; duplicates; a name with a comma; reading the role. `path_creds_test.go`: names that do not exist, which leave no cleanup record; a Grafana with no RBAC; a failure at each step, and a cancelled wait, leave nothing in Grafana (the cleanup record may stay until it is due).

**Phase 3: the helper.** `just check`

*   `grants.go`: `newHelper(ctx, s, cfg, t) (*helper, error)` finds the stack, stores the record, and creates the account and its token. Creating the token is retried on a 400 with `retryOn`, as for every new account. The helper's client is `newClient` with a copy of the config that has the stack's address and the helper's token. Its first call is retried on a 401. `helper.remove()` deletes it with `cleanUp`, `forget` and `queueNow`, in a context of its own with a 30-second limit, like `undo`. It may be called twice.
*   `path_creds.go`: `issue` makes the helper before the lookup, and defers `remove`. `create` calls `remove` after the assignments, before it creates the token.
*   `path_roles.go`: `cloud` mode accepts the fields.
*   Tests, `path_creds_test.go`: the helper is gone before the token is created, and after every failure; one that cannot be deleted is retried; one whose creation times out and then finishes is deleted when its record is due; an address that is not https.

**Phase 4: real servers.** `just test-integration`, and the acceptance test on a real stack.

*   `integration/openbao_test.go`: a team with access to one folder, used at once.
*   `acceptance_test.go`: the parent gets `stacks:read`. The test makes an Admin account on the stack through the Cloud API, and with it a team, a custom RBAC role and a limited account. It deletes them all. It checks a team and an RBAC role in `cloud` mode, and in `grafana` mode with the limited account as parent, for one chosen team.

**Phase 5: docs.** `just check`

*   `docs/designs/existing-roles-and-teams.md` (new): this document. `docs/designs/grafana-secrets-engine.md`: the two replaced statements, "What the parent needs", sections 2, 3, 4 and 7, the risk "A credential can escape its lease", "Future Improvements", Contracts 1, 3 and 4.
*   `docs/reference/api.md`, `docs/quickstart-oss.md`, `docs/quickstart-cloud.md`, `docs/security.md`.

A helper is not counted in `issue_total`. If its record is left to the periodic task, it is counted in `cleanup_total` like any other.
