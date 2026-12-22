---
name: rosa-boundary
description: Guides use and troubleshooting of the rosa-boundary CLI for ROSA investigation workspaces and sessions. Load when the user asks for Boundary CLI help or work on a Boundary investigation or session, not for unrelated ROSA tasks.
---

# ROSA Boundary CLI

Use the installed CLI's `--help` on the exact subcommand to confirm syntax. An
investigation is a reusable workspace; a session is an ECS task that uses it.
Loading this skill does not authorize any live operation.

## Select the target and authenticate

- `rosa-boundary config list-profiles` lists saved profiles.
  `rosa-boundary --profile "$PROFILE" config get` shows saved settings, not
  runtime overrides. Confirm the intended Boundary profile, AWS account and
  region, and the target ROSA cluster. Do not infer an OCM environment from a
  Boundary profile name. Use an operator-approved profile or catalog.
- Boundary uses the user's OIDC identity and temporary AWS credentials. If
  sign-in is needed, ask the operator to run `rosa-boundary --profile "$PROFILE" login`
  in their own terminal and complete the browser sign-in. A later command can
  prompt again; OCM is a separate authorization and can require a second
  approval. Never ask for, capture, or share codes or tokens.

## Inspect before changing anything

These examples require approved targets and access. Set `PROFILE`, `CLUSTER_ID`,
`INVESTIGATION_ID`, and `SESSION_ID` from confirmed values, not guesses. List
calls can authenticate and contact AWS; they are not offline commands.

```bash
rosa-boundary --profile "$PROFILE" investigation list --cluster-id "$CLUSTER_ID" -o json
rosa-boundary --profile "$PROFILE" session list --status all -o json
rosa-boundary --profile "$PROFILE" investigation close "$CLUSTER_ID" "$INVESTIGATION_ID" --status -o json
```

Use `-o json` on the leaf command where supported. Read the exit status and
warnings as well as stdout. `--status` reads the recorded investigation close
state; `--dry-run` previews a close without requesting it.

## Work within the approved session

- Get explicit authorization before creating, attaching to, executing in,
  uploading to, or closing sessions, changing credentials, or closing an
  investigation. Approval to inspect is not approval to make changes.
- `session create` starts a task and by default attaches and configures OCM.
  To start without attaching or injecting OCM credentials, use
  `rosa-boundary --profile "$PROFILE" session create "$CLUSTER_ID" --investigation-id "$INVESTIGATION_ID" --no-connect --with-credentials none -o json`.
  Use an approved existing investigation ID or omit `--investigation-id` only
  when creating a new one is intended. A failed create can leave a running
  task; check `session list --status all` before retrying.
- `session join "$SESSION_ID"` requires a controlling terminal, the Session
  Manager plugin, and the session creator's identity. For approved
  noninteractive commands use `session exec "$SESSION_ID" -- COMMAND [ARG...]`.
  Its exit status does not report the remote command's own exit status.
- Keep secrets and customer data out of prompts, commands, logs, and persistent
  workspace files. Use the supported task-scoped credential flows rather than
  copying tokens or kubeconfigs into the workspace.
- Exiting a shell does not stop its task. `session close "$SESSION_ID" --wait`
  waits for STOPPED, not verified audit sync, and leaves the investigation open.
  Treat `investigation close` as a separate request: preview with `--dry-run`,
  verify audit evidence, and confirm before submitting. An accepted request is
  not a completed close. Do not bypass confirmation with `--yes`, stop other
  tasks, or enable automatic close without specific authorization.

For setup and authentication, see the
[User Access Guide](https://github.com/openshift-online/rosa-boundary/blob/main/docs/runbooks/user-access-guide.md).
For cleanup and audit evidence, see the
[Investigation Workflow](https://github.com/openshift-online/rosa-boundary/blob/main/docs/runbooks/investigation-workflow.md).
