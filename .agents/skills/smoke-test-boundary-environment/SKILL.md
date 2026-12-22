---
name: smoke-test-boundary-environment
description: Runs the environment readiness runbook only when the user explicitly asks to smoke-test an already-deployed ROSA Boundary environment for general SRE use, such as “validate staging.” Uses the rosa-boundary CLI and in-session rta action list/describe reads without modifying a cluster. Not for verifying a PR, commit, or working-tree change, or for requests to plan or explain tests.
---

# Smoke-test a Boundary environment

Read the current [environment readiness runbook](../../../docs/runbooks/environment-readiness.md) in full on every invocation. Follow it for prerequisites, commands, checks, and cleanup. If it is missing or a step cannot be followed safely, report the blocker rather than substituting another procedure.

## Authorization

An explicit user request to run this smoke test (including `@smoke-test-boundary-environment staging`) authorizes creating, using, and cleaning up all disposable user-facing Boundary resources required by this skill and its referenced runbook in the requested deployment. This includes test investigations, their workspaces and sessions, configuring OCM credentials only for the test session, stopping tasks, and requesting normal investigation closure. After preflight and target verification, proceed without asking for separate approval or reconfirmation. Profile selection, private sign-in, and mandatory tool approval gates still apply.

## Preflight before questions or resource creation

An environment-only request such as “smoke test prod” covers **all deployed regions** in that environment. If the user names a region, test only that region; never silently substitute a different region for an invalid or unmatched one.

Run the bundled local, read-only helper; do not reconstruct its checks. For an environment-only request, discover distinct saved regions first:

```sh
bash <skill-directory>/scripts/preflight.sh --environment staging
```

Without `--region`, `TARGET_REGION=` lines are discovery only, not passed preflights. Cross-check saved regions against the deployment's documented region inventory when available. Include known deployed regions without a saved profile as blocked; do not silently shrink the scope or claim all-region readiness if coverage is incomplete or cannot be confirmed.

Run full preflight with an explicit region for every discovered or otherwise known target, or for just the region the user specified:

```sh
bash <skill-directory>/scripts/preflight.sh --environment staging --region REGION
```

Use the requested environment in both commands. Regional preflight selects by saved environment/region, reports account/region/OCM, compares environment overrides without printing their values, and checks required settings, installed CLI close capabilities and the Session Manager plugin. Neither mode signs in, changes configuration, or contacts AWS/OCM.

If multiple profiles match the selected region, ask only which listed profile to use and rerun with `--profile NAME`. If the installed CLI is missing or lacks required flags (especially async-close `--status`), stop and tell the user what is missing and to run `make install-cli` from a local checkout, then rerun preflight. A `dev` version string alone does not establish capabilities. Do not install, rebuild or switch binaries as part of the smoke test; never modify the active profile.

Use the reported profile and OCM URL rather than asking for discoverable values. Verify the resolved environment, account and region for each target. Ask only to resolve genuine target ambiguity, not to reconfirm the run. Treat TA as expected unless the operator explicitly identifies it as intentionally absent.

Do not modify CLI profiles, provision or repair deployments, or touch resources outside this run. The invocation authorizes only the scoped smoke test, not remediation.

Keep the target cluster untouched: do not log in to it or submit a Trusted Action, including a dry run. If a check fails, report what was observed and follow the runbook’s cleanup guidance. Treat any proposed fix as a separate task requiring explicit approval.

## Run multiple targets serially

- Regional preflights may be batched. Then run the live steps **one preflight-passed target at a time**, from login through cleanup and the single close-status check (or a documented cleanup blocker). Record blocked targets and pending closures and move on without waiting for the reaper.
- Do not run the same live step across profiles in parallel or delegate targets to concurrent sessions on the same workstation. Browser sign-in shares the local callback port `127.0.0.1:8400` across profiles. Later CLI commands can initiate sign-in again even after `login` succeeds, so serializing only explicit logins is not enough.
- If a callback reports `address already in use` or `state mismatch`, record the exact authentication error separately from any deployment finding. Do not proceed while another sign-in is active. If it happened during a create, reconcile and clean up that target as below instead of replaying the create.

## Execute the runbook, not an automated smoke-test wrapper

- Run `bash <skill-directory>/scripts/generate-cluster-id.sh` once per target and retain its output as the synthetic cluster ID for both investigations on that target; do not discover a real cluster through OCM. OCM authentication for TA discovery is still required.
- Interpret “TA catalog” as `rta action list` and `rta action describe get`, never `rta catalog` or `rta action run get`. No expected-action question is needed.
- Keep a separate ledger per target of the selected CLI/profile, cluster, and A/B investigation, session and access-point IDs as they are returned. Shell variables do not persist across separate tool calls; explicitly supply saved values without guessing IDs.
- Run the actual CLI steps individually and interpret their results. Capture exit status before parsing JSON; use `set -o pipefail` for pipelines and do not interpret failed authentication as empty data. Handle the deliberate duplicate's expected nonzero exit explicitly.
- Use the bounded PTY helper below for the runbook's join/in-session commands from a headless shell; do not infer attachment failure from the workstation's TTY state.
- On failure or unknown create outcome, stop new creates, reconcile exact run resources using lists, and perform scoped cleanup. Never retry an uncertain create, close unrelated resources, edit verification tags, or force cleanup.
- For current async close, a missing receipt in the preview does not prevent submitting the normal close request. Review identity/scope, submit, and check status once. Distinguish rejected, accepted/pending, and completed; do not wait for a reaper cycle in this runbook.

## Run one in-session command through a PTY

Use Linux or macOS with Python 3 (standard library only). After configuring OCM for B, run each command separately against the saved B task ID:

```sh
python3 <skill-directory>/scripts/session-command.py --profile "$PROFILE" --session "$SESSION_B" --timeout 60 -- rta version -o json
python3 <skill-directory>/scripts/session-command.py --profile "$PROFILE" --session "$SESSION_B" --timeout 60 -- rta --timeout 15s action list -o json
python3 <skill-directory>/scripts/session-command.py --profile "$PROFILE" --session "$SESSION_B" --timeout 60 -- rta --timeout 15s action describe get -o json
```

Interpret each result before running the next; skip description if listing fails. If TA is intentionally absent, run only version. Keep the shell tool's timeout above the helper's deadline plus its three-second shutdown allowance (for example, 75 seconds). The helper joins the existing task through the installed CLI, runs one allow-listed command as `sre` in an interactive login shell, and disconnects. It never creates resources, configures credentials, retries commands, stops tasks, or requests close. CLI JSON mode suppresses the exit-close prompt; no terminal input or approval answers are injected.

Require helper exit 0, `outcome: completed`, and `command_exit_status: 0`; inspect `output` using the runbook's assertions. `join_exit_status` alone does not prove command success. Treat timeout, interrupted, unverified, or output-limit results as incomplete; retain exact IDs, do not replay an unknown-outcome command, and proceed to scoped runbook cleanup. A forced local disconnect does not prove remote command termination or task cleanup. Report `diagnostics` without publishing authentication material. Do not replace this helper with `script`, blind piped input, direct AWS execution, or an end-to-end wrapper.

## Report

Give the environment and run IDs, the result of each check (passed, failed, blocked, or not applicable), and the cleanup disposition for each resource. Identify anything still open and who needs to follow up. Omit tokens, approval codes, transcripts, and customer data. Report only what the smoke test established; it does not verify audit delivery, workspace persistence, cross-user isolation, or timeout enforcement.

Report task STOPPED separately from investigation close requested/completed. Pending accepted closure is not a confirmed close or, by itself, a service bug. Use the requester as the default follow-up owner unless they name another; include the exact executable/profile/IDs/status command for pending work. For rejected, retained or cleanup-incomplete results, include the error or phase/reason/retryability and what remains. Do not claim general readiness if required join/TA checks were blocked. Describe observed errors separately from suspected causes; do not turn diagnosis into an unapproved repair.
