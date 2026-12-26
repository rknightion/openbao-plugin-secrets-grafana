---
description: The design of listing and retrying waiting cleanups in openbao-plugin-secrets-grafana.
kind: design
reader: contributor
design_status: built
---

# See and retry waiting cleanups

This page records a design. For how to see and retry cleanups today, see [Credentials that could not be deleted](../operations.md#credentials-that-could-not-be-deleted).

*   **Author:** Rob Knight
*   **Review:** Approved by a non-interactive EGM design review
*   **Date:** 2026-12-22

## Overview

When the engine cannot delete a credential in Grafana, it keeps trying every minute for 30 days. Then it logs an error and drops the record. Operators see a gauge, `cleanup_overdue`, and warnings in the OpenBao log. This design lets them list what is waiting, read why, and try at once. It also fixes two flaws: one record that always fails can hold up newer ones, and a token that lasts more than 30 days can drop out of view while it still works. It extends section 5 of the [engine design](grafana-secrets-engine.md).

## Terms

*   **Cleanup record**: says that after its due time nothing with a given name may exist in Grafana. The engine stores one before it creates anything, so every live lease has one.
*   **Overdue**: a record whose due time has passed. When a revocation fails, the engine stores a copy of the record that is due at once, and keeps the original. Both have the same name.
*   **Overdue cleanup**: one name with one or two overdue records. This is what the list shows and the gauge counts.
*   **Parent**: the one long-lived Grafana credential in `config`, which the engine uses for every call. A **rotation** replaces it with a new token and deletes the old one. If that deletion fails, `config` keeps the old token's name as `retiring_token_name` and the periodic task tries again. It is not a cleanup record.
*   **Target**: the Grafana instance, Cloud stack or Cloud region that a record is about.
*   **Periodic task**: runs about once a minute on the active node and handles overdue records, for at most 45 seconds.

## Problem

`cleanup_overdue` is 3. Which three credentials may still work, where are they, and why were they not deleted? Today the answer is in the server log of whichever node was active, which the person who runs the mount often cannot read. After fixing the cause, they wait and watch the gauge.

The gauge can also mislead: it counts a record and its copy as two.

## Goals

*   **G1**: list overdue cleanups with where they are, when the credential stops working by itself, and the last error.
*   **G2**: try them now, and see the result in the answer.
*   **G3**: reveal no credential.
*   **G4**: one record that always fails does not stop the others.
*   **G5**: a cleanup stays in view until 30 days after its token has expired. A token with no expiry, which only a rotation can leave, stays in view for 30 days.

Automatic cleanup still keeps an unconfirmed record until the give-up time. Only an explicit operator dismissal can stop it sooner.

## Design

| Request | Result |
| --- | --- |
| `bao list -detailed grafana/cleanup` | One entry for each overdue cleanup, with details |
| `bao write -f grafana/cleanup/retry` | Runs the cleanup now and returns the result |
| `bao delete grafana/cleanup/<name>` | Dismisses one overdue cleanup |

All three are forwarded from a standby to the active node.

### The list

Records that are not yet due are not listed. Most belong to live leases, which `sys/leases` shows, and there could be thousands. Some belong to requests with an unknown outcome, such as a timeout, and are listed when they are due.

The list holds at most 1000 entries, oldest first. A warning says if there are more.

| Detail | Meaning |
| --- | --- |
| `credential_type`, `url`, `stack`, `region` | Where it is |
| `overdue_since` | The earlier of the two due times of a record and its copy |
| `token_expires_at` | When Grafana stops accepting the token. After this, only a leftover object remains. If absent, take it that the token still works: it has no expiry, or the record is from version 0.1.0 |
| `gives_up_at` | When the engine drops the cleanup: 30 days after the latest of the two due times and `token_expires_at` |
| `attempts`, `last_attempt`, `last_error` | Tries by this node, and the message of the last one, which is also in the log and never holds a credential |
| `skipped_because` | Present if the last run did not try it: `config is missing`, `config points at another url`, `another cleanup for the same target failed: <error>`, or `the run ran out of time` |

Being skipped does not change the three fields above it.

These four fields are in memory. After a restart or a change of active node they are empty until the record is next tried. `overdue_since` is the reliable measure of how long something has been stuck. A failed revocation fills them in at once.

### Trying again

`cleanup/retry` does what the periodic task does: it deletes an old parent token that a rotation left behind, then handles the overdue cleanups. It never starts a rotation. (Scheduled rotation, and parents with an expiry, come from the design for scheduled rotation, which is built first.) It returns:

| Field | Meaning |
| --- | --- |
| `cleaned`, `remaining`, `skipped` | How many overdue cleanups were finished, how many are left, and how many of those were not tried |
| `gave_up` | List of what this run dropped because its 30 days are over, each as name and place. Look for them by hand. The periodic task writes the same to the log |
| `errors` | Map from a name to its error. Each error is shown once, for one of its names, and at most 10. A failure to delete the old parent token is one of them |
| `retiring_token_name` | The old parent token, if it is still there |

The three counts are always there. The others are left out when empty. The old parent token is not in the counts.

A warning says if the 45 seconds ran out. Only one run happens at a time. If one is running, `retry` returns an error that says so, and the periodic task skips its turn. If `skipped` is not 0, repeating `retry` tries others. The periodic task does the same every minute.

### One stuck record

Today, after one error that might meet every call to a target, such as no connection, 403 or 500, the task skips that target's other records until the next run. The next run starts with the oldest again. If the error belongs to that one record, the others are never tried.

With this change, each run takes the records in order of `last_attempt`, never tried first, then by due time. Only a real try sets `last_attempt`. So a record that fails goes behind the ones that were skipped because of it, and the next run tries those. This order is in memory too. If N records on a target always fail, a new one waits at most N runs.

### Tokens that last longer than 30 days

Today the 30 days run from each record's own due time. When a revocation fails, the copy is due at once and the original after the token has expired. If that is more than 30 days later, the copy is dropped and nothing tries, lists or counts the token until the original is due.

With this change the 30 days run from the latest of the two due times and the expiry of the token, and both records are dropped together. A cleanup is dropped only after a real try in that run, unless `config` is missing or points at another `url`.

### Counting

The gauge, the list and the results of `retry` count overdue cleanups, so a record and its copy are one. A run sets the gauge, and a successful dismissal refreshes it without making any Grafana calls.

## Alternatives considered

*   **Put the error in the metrics.** The metrics path needs no login, so it must not show names.
*   **Store the attempts in the record.** They would survive a restart. But that means a storage write for every try, copied to every node, for a message that comes back at the next try. After a restart, only the log has the earlier history.
*   **Let `retry` take one name.** It would reach a chosen record first. But the operator has usually fixed one cause for a whole target, and the new order reaches every record without anybody choosing.
*   **Never skip a target.** Simpler, and no record waits for another. But an outage would then spend the whole 45 seconds, and the Cloud API's limit on writes, on calls that must fail.
*   **A path to read one record.** The list returns everything already.

## Risks

| Risk | Mitigation or decision |
| --- | --- |
| The list shows names, addresses and Grafana's messages | It needs `list` on `cleanup`, and `retry` needs `update` on `cleanup/retry`. OpenBao's default policy grants neither, but a policy for the whole mount, such as `grafana/*`, may grant both. No credential is in either. The docs will give a policy |
| Somebody calls `retry` in a loop and spends the Cloud API's limit on writes | One run at a time, a 429 skips the target at once, and OpenBao rate limit quotas can limit the path |
| The caller stops waiting before 45 seconds are over | The run stops with the request, and the record it was trying does not count as tried. What it finished stays finished, and the periodic task does the rest |
| Thousands of overdue cleanups after a long outage | The list is capped, and each run continues where the last one stopped |

## Detailed Implementation Plan

This is built after the design for scheduled rotation. There, `periodic` calls `finishRotation`, `rotateIfDue` and the cleanups, and then sets the gauges. Here it becomes `rotateIfDue` and then `cleanAll`, which starts with `finishRotation` and sets `cleanup_overdue`, and then the two rotation gauges, also when `cleanAll` returns `errCleanupRunning`. `rotateIfDue` is outside `cleanMu`, so it runs even while a `retry` does. Files are changed unless marked new. Each phase ends with the named command passing.

**Phase 1: records, order and giving up.** `just check`

*   `backend.go`: `attempts` (a map from name to `{count, at, message, skipped}`, with a mutex of its own) and `cleanMu`.
*   `cleanup.go`:
    *   `cleanupRecord` gains `token_expires_at` (Unix seconds, left out when 0). `path_creds.go` sets it when it makes the record, and `path_rotate_root.go` when the new parent has an expiry.
    *   `dueRecords` returns one key for each name, the earliest.
    *   `cleanAll(ctx, s) (*cleanupResult, error)` takes `cleanMu` with `TryLock` and returns `errCleanupRunning` if it is taken. `periodic` ignores that error. It calls `finishRotation`, tries the records in order of last attempt and then due time, counts, and sets the gauge.
    *   The 45 seconds limit the calls to Grafana. Storage uses the caller's context. If storage fails, the run stops with that error.
    *   `failing` becomes a map from target to the error that stopped it.
    *   A record is given up at `max(due, due of linked_key, token_expires_at) + 30 days`, after a real try or if `config` is missing or has another `url`. Giving up calls `forget`.
    *   If the caller's context has ended, the failed try is not noted.
    *   At the end, `attempts` keeps only names that a fresh list shows as overdue.
*   `secret_token.go` (`revoke`) and `path_creds.go` (`undo`): after `queueNow`, note the failure in `attempts`.
*   `metrics.go`: the help texts of `cleanup_total` and `cleanup_overdue`.
*   Tests, `cleanup_test.go`: the oldest record always gets a 403 and the others are cleaned up in the next run; the gauge counts a record and its copy once; giving up; a failed revocation of a token that lasts 60 days is still tried on day 45 (this test raises the mount's longest lease); a failed rotation with a `parent_ttl` of 90 days is still tried on day 60; a revocation that fails during a run keeps its error.

**Phase 2: the paths.** `just check`, `just test-integration`

*   `path_cleanup.go` (new): `cleanup/?$` (list, with `logical.ListResponseWithInfo`, by `overdue_since`, at most 1000) and `cleanup/retry` (update). Both use `knownFieldsOnly` and `ForwardPerformanceStandby`. `errCleanupRunning` becomes HTTP 409. Times are RFC 3339. `backend.go` registers them.
*   `fake_test.go`: a hook that holds a call until the test lets it go.
*   Tests, `path_cleanup_test.go` (new): a live lease is not listed; a failed revocation is listed once, with its error, before and after the original is due; skipped records say why; `retry` cleans up after the fake recovers and sets the gauge; two runs at once; the old parent token; the token is in no response. `integration/cluster_test.go`: the test replaces the parent in `config` with a Viewer token, revokes, and reads `last_error` through a standby.

**Phase 3: docs.** `just check`

*   `docs/designs/waiting-cleanups.md` (new): this document. `docs/designs/grafana-secrets-engine.md`: sections 3, 4 and 5, Contracts 2 and 4.
*   `docs/operations.md`, `docs/reference/api.md`, `docs/security.md` (a policy for the two paths, and the 30 days).
