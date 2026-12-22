---
description: The design of scheduled rotation of the parent credential in openbao-plugin-secrets-grafana.
kind: design
reader: contributor
design_status: built
---

# Scheduled rotation of the parent credential

This page records a design. For how scheduled rotation works today, see [Rotate the parent on a schedule](../operations.md#on-a-schedule).

*   **Author:** Rob Knight
*   **Review:** Approved by a non-interactive EGM design review
*   **Date:** 2026-12-22

## Overview

This plugin is a secrets engine for OpenBao that issues short-lived Grafana credentials. Each mount (one enabled copy of the engine) holds one long-lived Grafana credential of its own, the parent, to create the others with. Today an operator replaces it with `config/rotate-root`. This design lets the engine do it on a schedule. It extends section 6 of the [engine design](grafana-secrets-engine.md) and replaces three of its rules: that nothing rotates on a schedule, that a new parent never has an expiry, and that a rotation is refused while an old token waits to be deleted.
## Terms

*   **Parent**: the Grafana token in `config` that the engine uses for every call. It belongs to a service account (`grafana` mode) or an access policy (`cloud` mode), named by `parent_identity`. The token's own name is `parent_token_name`.
*   **Periodic task**: a function that OpenBao calls about once a minute on the active node.
*   **Retiring token**: an old parent that a rotation has replaced and that is not deleted yet. The config holds its name. The periodic task already tries to delete it every minute, and logs each failure. Writing a new `token` by hand does not create one, and leaves an existing one in place unless `url` changes too.

## Problem

1.  A credential that can create others should not live for years, and rotation by hand is forgotten.
2.  A Grafana with a maximum token lifetime refuses tokens with no expiry. Rotation cannot work there, because the engine creates parents with no expiry: an expiry that nobody watches would stop the mount.

## Goals

*   **G1**: the parent is replaced on a schedule with nobody involved.
*   **G2**: with `rotation_period` and `parent_ttl` set, rotation works on a Grafana that limits token lifetimes.
*   **G3**: a scheduled rotation never makes a credential request fail.
*   **G4**: while OpenBao runs, an operator learns that rotation is failing at least half a `rotation_period` before the parent expires. This is for parents that the engine created with the current settings. For others, the alert comes 15 minutes after half of the known remaining life is over, so a parent with less than 30 minutes left expires first.

Not a goal: rotating at a given time of day.

## Design

### Settings

Two new fields in `config`:

| Field | Default | Meaning |
| --- | --- | --- |
| `rotation_period` | 0 (off) | Replace the parent when it has been in use this long. At least one hour |
| `parent_ttl` | 0 (no expiry) | Expiry of the parent tokens that the engine creates, by schedule or by `config/rotate-root`. At least one hour, and at least twice `rotation_period` |

Twice the period leaves one full period in which a failed rotation is tried again. So where Grafana limits lifetimes, `rotation_period` can be at most half that limit.

`rotation_period` needs `parent_identity` and `parent_token_name`, and in `cloud` mode `region`. A write that leaves one of them unset is refused. Writing a new `token` clears both names, as it does now, so that write must name them again or set `rotation_period=0`.

`parent_ttl` without `rotation_period` is allowed, so that rotation by hand works where Grafana limits lifetimes. Such a write returns a warning that nothing replaces the parent before it expires. A write that sets `rotation_period=0` while the parent has an expiry returns the same warning, with the date.

The engine also stores two times, and shows them when `config` is read:

*   `rotation_clock_start`: when the period began to count.
*   `parent_expires_at`: when Grafana will stop accepting the parent. Absent if it has no expiry or the engine has not been able to look.

### Checking the name

Rotation deletes the token called `parent_token_name`. If that is the name of another token of the same account, that other token is deleted, and the engine cannot tell. So when a config write leaves both names set, and `verify_connection` is not `false`, the engine looks the token up in Grafana:

*   If the identity or the token does not exist, or the token has expired, the write is refused. An expired token cannot be the parent, which works.
*   If it exists, its expiry is stored.
*   If the lookup fails in any other way (no permission, no `region`, 429, 5xx, no answer), the write succeeds with a warning that the name was not checked. The existing connection check comes first and still refuses a write if Grafana does not answer it.

If both names are set and the expiry has not been looked up, the periodic task looks it up, every minute until it succeeds. A schedule is not needed for that. So a mount that was configured before its Grafana was reachable learns the expiry as soon as it can. Each failure is a warning in the log, and does not hold up a rotation that is due. If the identity or token does not exist, the warning says so, and rotation cannot work until the name is corrected.

If a write changes the token, either name or `rotation_period`, and a schedule is set after it, the write returns a warning: which token will be replaced and deleted, and when.

### When

While `rotation_period` is not 0, a rotation is due at the earlier of:

*   `rotation_clock_start + rotation_period`;
*   half way from `rotation_clock_start` to `parent_expires_at`, if there is a known expiry.

The second matters when the period is made longer, or a token written by hand has an expiry. The settings alone would let that token expire first.

The clock starts when a token is written or created, when the value of either name changes, and when the schedule is turned on. So the first rotation comes after one period, or after half of the remaining life of the named token if that is sooner. That is the time there is to correct a wrong name. Writing the same names or period again does not start the clock. Writing `token` always does.

`config/rotate-root` still works at any time, and starts the clock again. The docs suggest running it once after setup, because a person has seen the first token.

### How

The periodic task runs the same function as `config/rotate-root`, under the same lock. It skips its turn if another change to `config` is running or there is a retiring token. A retiring token that cannot be deleted therefore holds up the schedule, and the alert below fires.

One thing differs: when the old token is deleted.

*   **`config/rotate-root`** deletes it before it returns. That matters after a leak. If the deletion fails, the command succeeds with a warning that the old token still works, as now, and the periodic task tries again. A credential request that read the config just before can fail with 401.
*   **A scheduled rotation** leaves it as the retiring token for at least two minutes; the periodic task deletes it at its next run after that. A credential request takes at most two minutes (the existing limits `issueTimeout`, 60 seconds, and after a failure `undoTimeout`, 30 more for each of the lease's account and a [helper account](existing-roles-and-teams.md#cloud-mode-a-helper-account)), so by then none uses it.

`config/rotate-root` no longer refuses to run while there is a retiring token. It deletes that one first, without waiting for the two minutes, and stops with an error if it cannot.

### Failure

A failed rotation leaves the old parent in use, as now. The periodic task tries again after ten minutes rather than one, because an attempt can make two writes, and the Cloud API allows 600 access policy writes an hour. Our tests suggest that the limit is for each parent, so issuing on the same mount shares it. A config write ends the wait. The wait is kept in memory, so a restart ends it too.

### Seeing it

*   Each failure is a warning in the log, and counts in the existing counter `rotate_total`, which has a label for the outcome.
*   Two gauges, set by the periodic task: `parent_rotation_due_timestamp_seconds`, present while `rotation_period` is set, and `parent_expiry_timestamp_seconds`, present while an expiry is known.
*   The docs give two alerts, and the dashboard and rules in the repository include them. The second leaves out mounts with a schedule. With a schedule: rotation is more than 15 minutes late, which is one failed attempt and one failed retry. With the shortest settings (one hour, two hours) that is 45 minutes before the parent expires. These gauges come from the engine, so they vanish if OpenBao is down, and the docs say to watch OpenBao itself too. Without a schedule: the parent expires within seven days. That one needs both names in the config, because the engine cannot find its own token without them, and one successful lookup.

The metrics path needs no login, so it now shows these two times to anybody who can reach it. It shows no names.

## Alternatives considered

*   **Leave the schedule to cron or CI.** That needs a client with rights on `config/rotate-root` and somebody to notice when it stops.
*   **One setting, with the expiry worked out from the period.** Simpler, but an expiry turns a long outage of OpenBao into a dead mount. That should be a choice.
*   **Rotate a hand-written token within a minute.** It shortens the life of a token that a person has seen, but a wrong `parent_token_name` would delete another token before anybody could correct it.
*   **Delete the old token at once, and have a request that gets a 401 read the config again.** No delay, but every call in the client would have to know about rotation. The delay uses the existing retiring step.

## Risks

| Risk | Answer |
| --- | --- |
| OpenBao is down, or rotation fails, until the parent expires | The mount stops until somebody writes a new token. The gauges warn of failed rotations; an outage of OpenBao needs its own alert. The docs say to set `parent_ttl` only where Grafana demands an expiry |
| `parent_token_name` names another token of the same account | That token is deleted at the first rotation, one period or half its remaining life after the write. The write returns a warning that names it, with the date |
| A tool such as OpenTofu writes the whole config again and again, `token` included | After the first rotation its token is dead. The write is refused, or with `verify_connection=false` it stops the mount. The docs will say to leave `token` and `parent_token_name` out of such a tool once the engine rotates it. A write with the name of a token that rotation replaced is refused |
| Two mounts share one parent token | The first rotation breaks the other mount. The docs will say to give each mount its own |
| A backup of OpenBao from before a rotation is restored | It holds a deleted parent. The docs say to write a new token after a restore |
| Anybody who can reach the metrics path sees when the parent rotates and expires | Accepted. No name or address is shown. OpenBao policies cannot restrict the path, so the docs will say to do it in a proxy or firewall if it matters |
| Rotation uses up the Cloud limit of 600 access policy writes an hour | A rotation makes 2 or 3 writes, and a failure waits ten minutes |

## Detailed Implementation Plan

This is built first of three designs that belong together. Files are changed unless marked new. Each phase ends with the named command passing.

**Phase 1: expiry in the client.** `just check`

*   `client.go`: `object` gains `Expires int64` (Unix seconds, 0 for none), from `expiration` (service account tokens) and `expiresAt` (access policy tokens). A value that does not parse counts as 0, because cleaning up uses the same call and must not fail.
*   `fake_test.go`: tokens get an absolute expiry from the fake's clock, which the test mount sets to its own. The token lists return it, null for none. A test can add a token with an expiry.

**Phase 2: settings, the name check, and `config/rotate-root`.** `just check`

*   `backend.go`: the field `rotateAfter time.Time`, protected by `configMu`.
*   `path_config.go`:
    *   Fields `rotation_period` and `parent_ttl` (`TypeDurationSecond`). The stored `config` gains `rotation_period`, `parent_ttl`, `rotation_clock_start`, `parent_expires_at` (integers, in seconds), `expiry_checked` (bool) and `retiring.delete_after` (integer).
    *   `mergeConfig` takes the time. A written `token` or a changed name sets `expiry_checked` false and `parent_expires_at` 0. Those, and `rotation_period` going from 0 to a value, set `rotation_clock_start` to now. It refuses, with a 400: `rotation_period` or `parent_ttl` that is not 0 and under 3600; `parent_ttl` that is not 0 and under twice `rotation_period`; a schedule without the names or region.
    *   After `verify`, `checkParentToken` does "Checking the name", with `findIdentity` and `findToken`, and sets `parent_expires_at` and `expiry_checked`. The warnings that show a date are made after it.
    *   A successful write sets `rotateAfter` to zero.
    *   Reading `config` returns the two durations in seconds, and the two times in RFC 3339, left out when 0.
*   `path_rotate_root.go`:
    *   `rotate(ctx, s, scheduled bool)` counts itself in `rotate_total`. Not scheduled: it first calls `retire` for an existing retiring token, in place of the refusal in `readyToRotate`, and returns the error if that fails. It passes `parent_ttl` as the lifetime to `createToken`. It sets `parent_expires_at` to the time before that call plus `parent_ttl` (0 without one), `expiry_checked` true and `rotation_clock_start` to now.
    *   The message for a 400 from Grafana becomes "if Grafana limits token lifetimes, set parent_ttl". The help text no longer says that the new token has no expiry.
*   Tests, `path_config_test.go` and `path_rotate_root_test.go`: `parent_ttl` reaches Grafana; `rotate-root` while a token is retiring; an unknown name; an expired token; a lookup that fails; every refused setting; every warning; `rotation_period=0` with `parent_ttl` set. Existing tests that write names which the fake does not have now create them first, and the test that expects a refusal while a token is retiring now expects success. Both are intended changes.

**Phase 3: the schedule.** `just check`

*   `path_rotate_root.go`:
    *   `config.rotationDue() (time.Time, bool)` works out "When".
    *   Scheduled, `rotate` sets `retiring.delete_after` to 120 seconds after a fresh `b.now()`, taken just before the config write, and returns without deleting. `finishRotation` does nothing before `delete_after`.
    *   `rotateIfDue(ctx, s, cfg)` returns at once if there is no config. It takes `configMu` with `TryLock` and reads the config again. If both names are set and `expiry_checked` is false it calls `checkParentToken` and stores the result. If a rotation is due, nothing is retiring and `rotateAfter` has passed, it rotates. Only a failed rotation sets `rotateAfter`, to now plus ten minutes. It copies the new config to `cfg`, like `finishRotation`, so that what follows uses the new parent.
*   `cleanup.go`: `periodic` calls `finishRotation`, `rotateIfDue`, the cleanups, and then sets the two gauges from `cfg`.
*   `metrics.go`: the two gauges, left out of the output when they do not apply.
*   Tests, `path_rotate_root_test.go`: due and not due; half way to an expiry; the old token works for two minutes and then does not, also when creating the token was slow; `rotate-root` during those two minutes; a failure keeps the old parent, waits ten minutes, and a config write ends the wait; a lookup that fails and is made later; one that finds no such name; turning the schedule on for an old parent; writing the same values again; both gauges; the counter.

**Phase 4: real servers.** `just test-integration`

*   `justfile`: a second Grafana container with `GF_SERVICE_ACCOUNTS_TOKEN_EXPIRATION_DAY_LIMIT=1`, given to the tests as `GRAFANA_LIMITED_URL`.
*   `integration/openbao_test.go`: on that Grafana, `rotate-root` fails without `parent_ttl` and works with `parent_ttl=12h`. On the first one, a hand-written parent that expires in four minutes, with `rotation_period=1h`, is replaced by the schedule within four minutes, and the mount still issues.

**Phase 5: docs.** `just check`

*   `docs/designs/scheduled-rotation.md` (new): this document. `docs/designs/grafana-secrets-engine.md`: the non-goal, section 6, "Future Improvements", Contracts 2 and 4.
*   `docs/operations.md`, `docs/reference/api.md`, `docs/quickstart-oss.md`, `docs/quickstart-cloud.md`, `docs/security.md` (the metrics path; one parent for each mount).
