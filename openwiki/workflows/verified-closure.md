---
type: workflow
title: Verified investigation closure
description: How Boundary records a close request, distinguishes task shutdown sync from verified backup, and reports cleanup independently.
tags: [investigations, verification, audit, efs]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-01T23:21:35.323Z
sources:
  - id: openwiki-source-e9906b078522ed0a08c64ff1
    resource: repo://entrypoint.sh
  - id: openwiki-source-6bf774b758d1eaaf7cc21e94
    resource: repo://internal/cmd/stop_session.go
  - id: openwiki-source-f6af557e33982c811eaa2ded
    resource: repo://lambda/create-investigation/close_requests.py
  - id: openwiki-source-53ded000b5419d48efde6aba
    resource: repo://lambda/reap-investigations/close_finalization.py
  - id: openwiki-source-13a9df7e50feb98129809599
    resource: repo://lambda/reap-investigations/test_close_finalization.py
generated: { by: "pi", at: "2026-12-01T22:35:53.152Z" }
---

# Verified investigation closure

Use `investigation close --status` to distinguish a recorded request from a completed close. `--wait` observes service status; ending the wait does not cancel the request.

## A session exit is not an investigation close

Leaving the interactive shell from `session create` or `session join` disconnects the CLI; it does not itself stop the ECS task. After a normal exit, the CLI may prompt to request investigation close (default **no**), or act on a previously registered `--auto-close` intent. A recorded request still needs reaper finalization.

`session close --wait` asks ECS to stop one task and waits for `STOPPED`. That confirms task state, not a successful or verified audit upload and not a completed investigation close. During shutdown, the container entrypoint attempts a best-effort S3 sync. Its log event and `report.json` explicitly say `unverified`, including when `transfer_rc` is zero, because other sessions or tasks may still write to the shared workspace. A failed or missing report also leaves that task-side sync unverified. Check it separately using the [audit and logging guide](../operations/audit-and-logging.md); neither a STOPPED task nor a populated prefix proves a consistent backup.

## Reaper verification and cleanup

An accepted close stores a request and its stop-consent scope; it does not authorize stopping an attached shell. The service refuses a new explicit request while a shell is attached, and the finalizer waits if a shell appears after acceptance. The reaper revalidates state, seals the access point, stops only consented tasks, and requires two quiet observations separated by the configured interval before measuring. Unknown observations block progress or invalidate the attempt.

Each attempt writes a source manifest, copies eligible files into its own S3 prefix, independently compares the destination with that manifest, then rechecks task state and the source before recording verification. The source manifest distinguishes an absent workspace (`workspace_present: false`) from a present but empty one. An absent workspace can yield a verified empty destination and completed close only when it remains absent at the final recheck; if it appears, the attempt is invalidated. Tests cover both the absent-workspace success and appearance-during-verification retention cases.

The service receipt has `observed-quiescence` assurance: it records the observations and evidence for that attempt but does not exclude writes after the final observation. Cleanup is reported separately. Normal close retains an existing EFS directory while deleting the access point; `completed` therefore does not mean the workspace directory was removed. An incomplete cleanup is reported as `cleanup_incomplete`, with the remaining directory, access point and task-definition state recorded for retry or investigation.

See [investigation lifecycle](investigation-lifecycle.md) for request and CLI behavior, [audit and logging](../operations/audit-and-logging.md) for evidence sources and access paths, and [testing and verification](../testing/verification.md) for test boundaries.
