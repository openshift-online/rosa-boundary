# Unchecked Go errors

The `go-unchecked-errors` pre-commit hook and optional Prow presubmit
`ci/prow/go-checks-unchecked-errors` use the same [errcheck-only config](../.golangci.errcheck.yml).
They analyze each touched Go module independently and use golangci-lint's
`--new-from-patch` to report findings only on added Go lines. The Python wrapper
trusts golangci-lint's patch filtering; it does not recheck the reported line
numbers against the diff. Both ignored calls and blank assignments such as
`_ = f()` are checked. Findings are advisory (exit 0); an unusable analyzer,
invalid config, missing PR base, or typecheck error fails the check. Test
diagnostics are labeled and counted separately. Existing lint, build, and test
checks are unchanged.

Run the hook from the repository root after staging changes:

```sh
uv run --group localstack pre-commit run go-unchecked-errors
```

With no staged Go files the hook skips. Pre-commit temporarily hides unstaged
tracked edits; untracked Go files still affect Go package loading. The checker
uses `golangci-lint` from `PATH` if it matches the version pinned in
[`.pre-commit-config.yaml`](../.pre-commit-config.yaml), otherwise `go run` builds
that version on demand with the local Go toolchain. A first run may download
modules; use the project's Go version to build a compatible linter. With a
matching installed binary and warm caches on macOS arm64, the hook itself took
**0.69 s** for a Boundary-only change and **1.97 s** for a Trusted-Actions-only
change. As with the default Go build, the check only loads files for the current
platform and default build tags; it does not enable integration-only tags.

## Policy and local evidence

The check keeps errcheck's built-in exclusions but does not use Trusted Actions'
`std-error-handling` preset. A v2.15.0 probe reported unchecked `(*os.File).Close`
and `fmt.Fprintf` to an `*os.File`; enabling the preset suppressed both. By
default `fmt.Fprintf` to a `*bytes.Buffer` and `fmt.Printf` were ignored; turning
off errcheck's built-in exclusions reported both. Generated Go is excluded
when it has the standard Go generated-code marker.

If a discard is intentional and not already exempt, put a reason on that call,
not a broad config exception. For example, a read-only input can use
`defer input.Close() //nolint:errcheck // read-only input; close has no data to flush`.
Errors that matter to the caller should still be handled. No production
suppression was added for this rollout.

Full-module A/B results at `b92bc3a`, golangci-lint **v2.15.0** built with
Go **1.27.4** on macOS arm64. Only `check-blank` changed (these are diagnostics,
not confirmed bugs):

| Module | Blank off (production / test) | Blank on (production / test) |
| --- | ---: | ---: |
| Boundary | 1 / 0 | 76 / 108 |
| Trusted Actions | 44 / 34 | 69 / 78 |

The review sites were rerun at the exact commits from their review comments:

| PR | Review commit and location | Blank off | Blank on |
| --- | --- | --- | --- |
| [#643](https://github.com/openshift-online/rosa-boundary/pull/643) | `b327d24`, `internal/aws/session.go:111` | No | Yes |
| [#922](https://github.com/openshift-online/rosa-boundary/pull/922) | `1f842f0`, `internal/cmd/audit_close_evidence.go:177` | No | Yes |
| [#927](https://github.com/openshift-online/rosa-boundary/pull/927) | `a15019c`, `internal/cmd/join_session.go:302` | No | Yes |
| [#865](https://github.com/openshift-online/rosa-boundary/pull/865) | `081a135`, TA `internal/rta/execution.go:134` | Yes | Yes |

## Prow rollout

Land the checker in rosa-boundary first, then rehearse and enable the optional
presubmit in `openshift/release`. It compares the checked-out PR merge result
to Prow's `PULL_BASE_SHA` and publishes the report in the job log and
`unchecked-errors.txt` under Artifacts. A local hook and simulated presubmit
reported both new discard forms and a test-only finding, while leaving legacy
lines and a reasoned line suppression quiet. A typecheck failure exited nonzero.
Confirm the report and artifact on a real rosa-boundary PR before considering
any blocking policy. Local checks do not verify the hosted job.
