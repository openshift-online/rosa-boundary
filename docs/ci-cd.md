# CI/CD and verification: external evidence snapshot

**Reviewed 2026-11-13.** This records external configuration observed during the original review, not current settings or successful runs. The review used Boundary at [`18df81e`](https://github.com/openshift-online/rosa-boundary/tree/18df81e8682ce78f4789d7442989ebc8f739543c), [`openshift/release` at `df694b8`](https://github.com/openshift/release/tree/df694b879cb5470dd61e84ddddddb52e316daf1d), and [`releng/konflux-release-data` at `06b5726`](https://gitlab.cee.redhat.com/releng/konflux-release-data/-/tree/06b5726f43e477e25cc25400da59332597a287b5) (internal; VPN and access required).

For repository-owned PipelineRuns, HCP workspace declarations, OWNERS, Make targets and hooks, start with the [generated CI/CD reference](../openwiki/operations/ci-cd-and-quality-gates.md) and check current source. For local validation, see the [testing guide](testing.md) and [Trusted Actions testing guide](../components/trusted-actions/TESTING.md). The two components have separate test suites, images and Terraform states.

## Prow

The reviewed [Boundary ci-operator config](https://github.com/openshift/release/blob/df694b879cb5470dd61e84ddddddb52e316daf1d/ci-operator/config/openshift-online/rosa-boundary/openshift-online-rosa-boundary-main.yaml) and [TA variant](https://github.com/openshift/release/blob/df694b879cb5470dd61e84ddddddb52e316daf1d/ci-operator/config/openshift-online/rosa-boundary/openshift-online-rosa-boundary-main__trusted-actions.yaml) generated [presubmit jobs](https://github.com/openshift/release/blob/df694b879cb5470dd61e84ddddddb52e316daf1d/ci-operator/jobs/openshift-online/rosa-boundary/openshift-online-rosa-boundary-main-presubmits.yaml) with `always_run: false`:

| PR context suffix | What the reviewed job selected and ran |
| --- | --- |
| `coverage`, `images`, `lambda-unit-tests` | Skipped TA-only changes. Coverage was optional and uploaded root Go coverage to Enterprise Codecov. Images built the test runners, not the shipping container. The Lambda job tested create-investigation, not the reapers. |
| `localstack-integration-tests` | Selected Boundary runtime, infrastructure and test paths as specified in the job. Ran `make test-localstack-ci`; check JUnit for individual skips. Emulated AWS is not live AWS. |
| `trusted-actions-make-test` | Selected TA source, workspace and pipeline paths as specified in the job. Ran the TA Makefile's `test` target, not the Postgres, race or integration-tagged suites. |

The [postsubmit](https://github.com/openshift/release/blob/df694b879cb5470dd61e84ddddddb52e316daf1d/ci-operator/jobs/openshift-online/rosa-boundary/openshift-online-rosa-boundary-main-postsubmits.yaml) published root coverage after merge, excluding TA-only changes. The [OpenWiki config](https://github.com/openshift/release/blob/df694b879cb5470dd61e84ddddddb52e316daf1d/ci-operator/config/openshift-online/rosa-boundary/openshift-online-rosa-boundary-main__openwiki.yaml) scheduled Tuesday/Thursday [prepare/update/publish steps](https://github.com/openshift/release/tree/df694b879cb5470dd61e84ddddddb52e316daf1d/ci-operator/step-registry/rosa/boundary/openwiki) that opened a documentation PR, not a functional test. No nightly real-AWS Boundary E2E job appeared in the configs reviewed; that does not exclude jobs defined elsewhere.

### Prow coverage and Codecov

The pinned Prow config above runs `unset GOFLAGS; make codecov` from the
`src` image for both `coverage` (optional presubmit; retrigger with
`/test coverage`) and `publish-coverage` (main baseline). Both mount the
`rosa-boundary/codecov-secret` collection/group at `/var/run/codecov-secret`.
The older unconditional-trigger and nested-Podman coverage descriptions do
not match this snapshot.

The original rollout is recorded in [coverage targets and uploader #112](https://github.com/openshift-online/rosa-boundary/pull/112),
[Codecov policy #170](https://github.com/openshift-online/rosa-boundary/pull/170),
and [Prow jobs openshift/release#82021](https://github.com/openshift/release/pull/82021).
The historical setup used App-SRE Enterprise Codecov and the `codecov-appsre`
GitHub App for PR metadata, diff comments and commit statuses. The legacy
[CI Vault](https://selfservice.vault.ci.openshift.org) record named
`selfservice/openshift-online-rosa-boundary/codecov-secret` and a secretsync
mapping to `ci/rosa-boundary-codecov`; do not assume that mapping still exists.
Verify the active collection/backend and app permissions with CI/App-SRE
administrators. Do not copy credentials into local environments or logs.

The [Makefile](../Makefile) owns coverage generation; the
[uploader](../scripts/codecov.sh) owns the pinned, checksum-verified CLI,
Prow metadata, PR versus baseline arguments and expected mounted files
(`CODECOV_TOKEN` and `CODECOV_ENTERPRISE_URL`). [Codecov policy](../codecov.yml)
owns exclusions, flag/carryforward, thresholds and informational statuses.
Check both base and head uploads when a diff comment is missing; confirm actual
branch rules and app delivery rather than inferring them from the policy.

### Prow LocalStack

The pinned config runs `pull-ci-openshift-online-rosa-boundary-main-localstack-integration-tests`
with nested Podman. It exports `LOCALSTACK_AUTH_TOKEN` from the mounted
LocalStack secret; confirm live provisioning and key/mount mapping with CI
administrators, not by changing onboarding secrets.

The Lambda unit test job and the LocalStack integration job use separate
runners. Lambda tests target Python 3.14; the LocalStack integration image's
[Python 3.11 compatibility install](../tests/localstack/pyproject.toml) reads
the root dependency group through [the setup adapter](../tests/localstack/setup.py).
It requires the full checkout but does not install the root project. Keep
that contract until the external LocalStack runner is migrated.

The [CI entrypoint](../tests/localstack/ci-run.sh) needs an existing writable
`ARTIFACT_DIR` and the exported token, not the local `.env`. See the
[generated CI reference](../openwiki/operations/ci-cd-and-quality-gates.md#local-tests-lint-and-pre-commit)
for the Podman executor, required-service readiness and separate JUnit guard.
Check individual skips; an accepted CI report is not proof every case ran.

## Konflux release configuration

The [Enterprise Contract integration scenarios for Boundary](https://gitlab.cee.redhat.com/releng/konflux-release-data/-/blob/06b5726f43e477e25cc25400da59332597a287b5/tenants-config/auto-generated/cluster/kflux-prd-rh02/tenants/rosa-tenant/appstudio.redhat.com_v1beta2_integrationtestscenario_rosa-boundary-main-enterprise-contract.yaml) and [TA](https://gitlab.cee.redhat.com/releng/konflux-release-data/-/blob/06b5726f43e477e25cc25400da59332597a287b5/tenants-config/auto-generated/cluster/kflux-prd-rh02/tenants/rosa-tenant/appstudio.redhat.com_v1beta2_integrationtestscenario_rosa-trusted-actions-main-enterprise-contract.yaml) were defined outside this repository. A configured scenario is not proof that a scan passed, blocked merge or accepted an image.

The [Boundary ReleasePlan](https://gitlab.cee.redhat.com/releng/konflux-release-data/-/blob/06b5726f43e477e25cc25400da59332597a287b5/tenants-config/auto-generated/cluster/kflux-prd-rh02/tenants/rosa-tenant/appstudio.redhat.com_v1alpha1_releaseplan_rosa-boundary-releaseplan.yaml) declares `auto-release: "true"` and selects the [Boundary ReleasePlanAdmission](https://gitlab.cee.redhat.com/releng/konflux-release-data/-/blob/06b5726f43e477e25cc25400da59332597a287b5/config/kflux-prd-rh02.0fk9.p1/service/ReleasePlanAdmission/rosa/rosa-boundary.yaml). That admission maps the ECS component to production Quay, and the Lambda component to production Quay **and ordinary ECR source repositories in stage and prod `us-east-1`**, with SHA/digest tags. This records the inspected external image-release configuration, not current Lambda deployment. Regional Terraform now packages `create-investigation` as a ZIP; neither a Konflux image release nor ECR replication deploys it; see [staging delivery](staging-deployment.md#container-image-updates). The reviewed internal `main` **does not contain** the older `rosa-boundary-lambda-ecr-stage.yaml` admission still present in some local clones; do not cite it as current.

TA's [ReleasePlan](https://gitlab.cee.redhat.com/releng/konflux-release-data/-/blob/06b5726f43e477e25cc25400da59332597a287b5/tenants-config/auto-generated/cluster/kflux-prd-rh02/tenants/rosa-tenant/appstudio.redhat.com_v1alpha1_releaseplan_rosa-trusted-actions-releaseplan.yaml) also declares `auto-release: "true"` but points to admission **`rosa`**, while the inspected [generic ROSA admission](https://gitlab.cee.redhat.com/releng/konflux-release-data/-/blob/06b5726f43e477e25cc25400da59332597a287b5/config/kflux-prd-rh02.0fk9.p1/service/ReleasePlanAdmission/rosa/rosa.yaml) does not list the TA application. Treat this as a configuration discrepancy to verify in live Konflux; **do not claim successful automatic TA publication** from the label alone.

## GitHub-managed checks

On the review date, the [GitHub Actions API](https://api.github.com/repos/openshift-online/rosa-boundary/actions/workflows) listed service-managed Copilot code review, Dependabot Updates, Dependency Graph and CodeQL workflows. That listing does not establish scope, activation or required checks. See [dependency management](dependency-management-automation.md) for the repository's updater configuration.

## Verify live results

1. **PR:** Inspect the actual GitHub checks and applicable branch rules. Match Prow contexts to the current job selectors and inspect the logs, JUnit skips and Codecov upload where applicable. A missing job is not a pass.
2. **Image:** In Konflux, match the run to the commit and component. Check the build, digest, architecture, scans, Enterprise Contract result and release; confirm that the expected digest reached each intended registry and Region.
3. **Deployment:** In HCP Terraform, verify the effective settings and review the relevant meta-workspace and downstream plans, then check the target apply and deployed version. A meta plan is not a downstream AWS plan, and publishing an image does not update the deployed pin. Follow [Boundary staging delivery](staging-deployment.md#how-a-code-change-becomes-live) or the [TA deployment guide](../components/trusted-actions/docs/deployment.md).

Review changes to external evidence manually, including private release data; the scheduled OpenWiki job does not maintain this snapshot.
