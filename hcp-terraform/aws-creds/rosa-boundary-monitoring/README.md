# Bootstrap the ROSA Boundary monitoring account

This root owns HCP Terraform's IAM federation in AWS account `630584540754`.
Only `hp-platform-engineering / rosa-boundary / rosa-boundary-monitoring-aws-creds`
can assume these roles. The plan role can read the bootstrap IAM resources.
The apply role can also update the OIDC provider's TLS thumbprint. An authorized
operator handles changes to IAM roles, trust, or permissions through the same
workspace state. [Monitoring account ticket](https://redhat.atlassian.net/browse/ROSAENG-77562)

## Register the workspace

Land this directory on the default branch before applying the reviewed
registration in `meta-rosa-rosa-boundary`. Verify that the workspace points to
this directory and uses local execution, with both auto-apply settings off and
no variable sets or run triggers attached. Terraform stores state in HCP
Terraform from the first run through the `cloud` block. Verify that
`rosa-boundary-tfe-creds` exists for the remote handoff and that the approved
`TFE_TOKEN` is available from its secure source for the local bootstrap.
[Workspace registration](../../rosa-boundary/main.tf)
[Production bootstrap](https://github.com/openshift-online/rosa-boundary/pull/391)
[Platform guide](https://github.com/openshift-online/infra-platform/blob/main/docs/aws-dynamic-creds.md#option-3--local-execution-last-resort)

## Apply once with temporary member-account access

An authorized operator runs this from the reviewed checkout in a fresh Bash
shell. If member-role assumption is denied, hand off to an authorized AppSRE
or Boundary administrator with access to the monitoring account.

```bash
set +x
rh-aws-saml-login rhcontrol || exit 1
member_env=$(osdctl account cli -p rhcontrol -i 630584540754) || exit 1
eval "$member_env" || exit 1
unset member_env
aws sts get-caller-identity || exit 1
```

Proceed only if `Account` is `630584540754` and `Arn` identifies the approved
member-account role. Check for an existing `app.terraform.io` provider.

```bash
aws iam list-open-id-connect-providers || exit 1
```

If the list includes `arn:aws:iam::630584540754:oidc-provider/app.terraform.io`, stop
and resolve ownership with its maintainer before creating or adopting anything.

Use `terraform login` for HCP state and registry access. Supply the separately
approved `TFE_TOKEN` for the `tfe` provider. Confirm `init` selected
`rosa-boundary-monitoring-aws-creds`.

```bash
terraform login app.terraform.io || exit 1
cd hcp-terraform/aws-creds/rosa-boundary-monitoring || exit 1
unset TFE_TOKEN
printf 'Approved TFE token: '
IFS= read -r -s TFE_TOKEN || exit 1
printf '\n'
env TFE_TOKEN="$TFE_TOKEN" terraform init || exit 1
env TFE_TOKEN="$TFE_TOKEN" terraform validate || exit 1
env TFE_TOKEN="$TFE_TOKEN" terraform plan || exit 1
```

Review the planned OIDC provider, the two roles and their policies and
attachments, and the HCP variable set and its three variables. Confirm each role
trusts only the literal subject for this organization, project, workspace, and
its own `run_phase` (`plan` or `apply`), with audience `aws.workload.identity`.
Stop on unexpected changes, replacements, or deletes. After approval, review
the plan displayed by `apply` again before confirming.

```bash
if ! env TFE_TOKEN="$TFE_TOKEN" terraform apply; then
  unset TFE_TOKEN
  exit 1
fi
unset TFE_TOKEN
```

Record the applied Git revision, account ID and generated variable-set name in
the bootstrap ticket. Close the temporary AWS session shell.

## Switch to remote execution

In a follow-up PR, set `execution_mode = "remote"` on the existing credentials
workspace. Keep both auto-apply settings off. Set `variable_set_names` to
`rosa-boundary-tfe-creds` and the exact set reported by the bootstrap output
`dynamic_credentials_variable_set`, expected to be
`rosa-boundary-rosa-boundary-monitoring-default-aws-dynamic-creds`. Confirm the
generated set supplies `TFC_AWS_PROVIDER_AUTH=true`.
`TFC_AWS_PLAN_ROLE_ARN` should reference `hcp-tf-rosa-boundary-monitoring-default-plan`
and `TFC_AWS_APPLY_ROLE_ARN` should reference `hcp-tf-rosa-boundary-monitoring-default-apply`,
both in account `630584540754`.
Review the meta plan for an in-place change to the same workspace and keep AWS
authentication on OIDC. [Production remote handoff](https://github.com/openshift-online/rosa-boundary/pull/392)

Once the meta apply completes, queue a plan-only run from **Runs → + New run**.
Confirm the run succeeds without unexpected changes and verify the corresponding
`AssumeRoleWithWebIdentity` event for the monitoring plan role in AWS CloudTrail.
Review the first apply separately and record apply-role evidence when an apply
phase runs.

Add a separate role group and variable set for the monitoring workload when
its workspace and permissions are reviewed. AWS Organizations Metrics
Centralization is configured by the management account or delegated
administrator before CloudWatch Omni is set up in the monitoring account.
[CloudWatch Omni ticket](https://redhat.atlassian.net/browse/ROSAENG-77563)
