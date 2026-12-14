# Run trusted actions from YAML

```bash
rta script run actions.yaml --cluster <id> --audit-reference-link OHSS-1234
```

The cluster and audit reference apply to every action in the file. Use a ticket
key or an incident URL with `--audit-reference-link` (or `-l`). The command uses
the same API, credentials, permissions, and audit trail as `rta action run`.
It does not run shell commands or expose `--force`. `--timeout` bounds the whole
batch, not each action.

```yaml
parallel_groups:
  monitoring:
    - name: pods
      action: get
      on_error: stop
      params: {resource: pods, namespace: openshift-monitoring}
    - name: events
      action: get
      on_error: continue
      params: {resource: events, namespace: openshift-monitoring}
  nodes:
    - name: node-details
      action: describe-nodes
      on_error: stop
```

Use one YAML document (up to 1 MiB). `parallel_groups` maps user-chosen group
names to nonempty action lists. Each entry needs a unique `name` for the report,
an `action` from `rta action list`, and `on_error: stop` or `on_error: continue`.
Optional `params` maps parameter names to string values, like `--param` in
`rta action run`. The CLI validates the file's structure before sending any
requests; the API still validates each action and its parameters at submission.

Groups run concurrently; entries within a group run in order. `stop` skips the
rest of that group after an error; it does not stop other groups. `continue`
moves to the next entry after the previous execution finishes or the server
rejects its submission. The CLI retries transient status check failures until the
batch deadline. If the CLI cannot confirm the previous execution has finished or
was rejected, it reports the unknown outcome and skips the rest of that group.
It does not retry submissions, which could run an action twice if the server
accepted the first request. A client timeout does not cancel a submitted execution.

Stdout contains one JSON document. Batch reports preserve the `parallel_groups`
keys and action list order. Each entry has `name`, `result`, and `output` (the
server's JSON output, or `null` if unavailable). `result` is `succeeded`, `failed`
(the server reported failure or timeout), `error` (the CLI could not submit,
track, or fetch output), or `skipped`. Entries include execution details and
an error message when available. The CLI exits nonzero unless all actions
succeeded. Errors before the batch starts return `{"error":"..."}` instead.
