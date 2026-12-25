# ROSA Boundary: bootstrap a personal dev account

Use a current ROSA Boundary checkout and **your own** AWS account with administrator access, AWS CLI, Terraform `>= 1.15, < 2.0`, Podman, Go, a GitHub token for image builds, and an SRE login provisioned in an approved development Keycloak realm. This is a local-state **dev** deployment, not the HCP staging workflow. Keep Terraform state, `.env`, and credentials private. This repository does not deploy an identity provider; reuse an approved existing one. Obtain your account, region, OIDC provider, client, required group/role, and approved test cluster from your operator; no other contributor's values are defaults.

Development is not limited to the managed regions (`us-east-1` and `us-west-2`). Before provisioning in another commercial AWS region, confirm that it is enabled for your account, has the required AWS services and VPC endpoints, and publishes the approved Python 3.14 x86_64 Powertools layer. Set `aws_region` explicitly in each new Terraform root; use separate regional and network state rather than changing the region of an existing state. If adding a region to an existing development account, reuse account IAM and its original `legacy_policy_region`. Review the account root's `bedrock_logging_source_regions` to keep the original region and permit logging from the new one. Leave the optional PagerDuty partner intake unset; its separate regional constraint has not changed.

1. **Request Keycloak access.** If the approved instance needs a development realm, share the [Keycloak realm setup guide](../configuration/keycloak-realm-setup.md) with its administrator. Ask an administrator to create your SRE user in the approved realm and assign the required realm role/group (for example, `ai-sd-sre`). Do not use an administrator login for the CLI. Confirm the public OIDC client emits the configured role and the principal tag matching `abac_tag_key` (for example, `principal_tags.username`). Distinguish the provider's **base URL** (CLI input) from the issuer (base URL plus `/realms/<realm>` for this Keycloak setup). Independently verify the issuer TLS thumbprint; do not copy a historical thumbprint.

2. **Account IAM first.** Set `ACCOUNT` and `REGION` to your approved values and confirm `aws sts get-caller-identity` returns **your** account. Copy `deploy/account/terraform.tfvars.example` to `deploy/account/terraform.tfvars`. Supply your account/region, issuer/thumbprint/client, budget email/limit, `legacy_policy_region` and `legacy_role_tag_region` matching your original region, `adopt_existing_resources = false`, and your approved OIDC group enforcement settings (`enable_oidc_group_enforcement = true` and the actual `required_oidc_role`, if applicable). Choose a budget notification email explicitly for **this account**; do not copy a stage/prod recipient into a personal dev deployment. The 50%, 80%, and 100% budget notifications can each send a subscriber verification email. For minimal dev without approved Bedrock agreements use `bedrock_model_agreements = {}`; that alone does not prove Bedrock access is restricted. Inspect `deploy/account/Makefile`, then `make -C deploy/account init plan`; review the plan before `make -C deploy/account apply`. If the account already has regional/IAM state, follow the [ownership handoff](../../deploy/account/README.md#existing-deployment-handoff) instead of creating duplicate roles or importing automatically.

   **Bedrock model approval before agent testing:** follow the
   [model-access approval gate](bedrock-model-access.md#confirm-the-target-and-obtain-approval). Anthropic requires a
   first-use form; review any model terms/activation separately using an approved
   account operator. Allow propagation and verify a bounded, approved inference
   request. Do not give investigation tasks Marketplace subscription permissions
   or equate catalog metadata with working access.

3. **Network.** For a new network, create `deploy/network/terraform.tfvars` with your account/region and `stage = "dev"`; select non-overlapping CIDRs and set `availability_zones` to at least two AZs in the target region (the defaults are in `us-east-1`). The AZ and public/private subnet CIDR lists must have the same length. Inspect the network Makefile, run `make -C deploy/network init plan`, review, then `make -C deploy/network apply`. Use `make -C deploy/network output` to obtain the VPC and **private** subnet IDs; the network provides internet/NAT routing for Fargate. Reuse an existing VPC only after verifying its subnet/routing and ownership instead of provisioning another one.

4. **Build and publish the task image before regional apply.** Supply `GITHUB_TOKEN` securely. If unset and `gh` is authenticated, `export GITHUB_TOKEN="$(gh token)"` may be used without printing the token. Build through the root Makefile and verify the image architecture before publishing. For an AMD64 task:

   ```bash
   make build-amd64
   podman image inspect rosa-boundary:latest-amd64 --format '{{.Architecture}}' # amd64
   ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
   REGION="${REGION:?Set REGION to your approved AWS region first}"
   TAG="${TAG:?Set TAG to a unique approved source revision tag first}"
   ECR="$ACCOUNT.dkr.ecr.$REGION.amazonaws.com"
   aws ecr create-repository --repository-name rosa-boundary --region "$REGION" # new repository only
   aws ecr get-login-password --region "$REGION" | podman login --username AWS --password-stdin "$ECR"
   podman tag rosa-boundary:latest-amd64 "$ECR/rosa-boundary:$TAG"
   podman push "$ECR/rosa-boundary:$TAG"
   aws ecr describe-images --repository-name rosa-boundary \
     --image-ids "imageTag=$TAG" --region "$REGION" \
     --query 'imageDetails[0].imageDigest' --output text
   ```

   Replace the tag placeholder and record the observed digest. Configure Terraform using an `@sha256:...` image URI when possible: a mutable `:latest` tag or a local Podman image is not proof of which image a task launched. Do not publish until the account, tag, revision, architecture and test scope are approved.

5. **Regional.** Copy `deploy/regional/terraform.tfvars.example` to `deploy/regional/terraform.tfvars`. Supply your account/region, `stage = "dev"`, the account root's `legacy_policy_region`/role prefix, VPC/private subnet IDs, pushed image URI, OIDC issuer/thumbprint/client, `required_groups`, and `abac_tag_key` matching the token's principal tag. In `us-east-1` with a 12-digit account ID and `stage = "dev"`, the `project` value must be at most **16 characters**: the Bedrock payload bucket appends `-bedrock-invocations` to the account/project/stage/region name, and S3 limits bucket names to 63 characters. `rosa-boundary-dev` fits as a *project-stage prefix* (`project = "rosa-boundary"`), but is too long as the `project` value itself. Use `enable_kube_proxy = false` if no working sidecar secret is configured. Use the approved regional Powertools layer revision for the source-only ZIP. A gitignored root `.env` must include `KEYCLOAK_ISSUER_URL` for the regional Makefile; also set `TF_VAR_abac_tag_key` and `TF_VAR_enable_kube_proxy` to the intended values because that Makefile's fallbacks override tfvars. Inspect the Makefile and effective variable precedence **without printing secrets**. Run `make -C deploy/regional init`, `make -C deploy/regional validate`, and `make -C deploy/regional plan`; review the account guard, changes, cost, IAM/ABAC and audit effects before `make -C deploy/regional apply`. Do not run Terraform directly or use the targeted, auto-approved `lambda` target.

   **Region-specific inputs.** For `powertools_layer_revision`, select the exact AWS publisher ARN for Python 3.14 x86_64 in your region from the [Powertools layer list](https://docs.aws.amazon.com/powertools/python/latest/includes/_layer_homepage_x86/) and follow the [layer qualification checklist](../configuration/lambda-powertools.md#qualify-a-release-per-function-and-region). Before applying, run this read-only check as the deployment identity with `POWERTOOLS_LAYER_ARN` set to that versioned ARN:

   ```bash
   aws lambda get-layer-version-by-arn --region "$REGION" --arn "$POWERTOOLS_LAYER_ARN" \
     --query '{ARN:LayerVersionArn,Revision:Version,Runtimes:CompatibleRuntimes,Architectures:CompatibleArchitectures,SHA256:Content.CodeSha256}'
   ```

   Use the verified numeric `Revision`, not the Python package version or a pin copied from another region. Outside the US, replace the example's US `claude_default_model` with a supported, approved profile for the deployment geography. Select a global profile only with explicit residency approval. Check that the regional bucket name still fits the 63-character limit when your region name is longer than `us-east-1`.

   **Audit retention in a throwaway account.** The audit bucket applies a
   COMPLIANCE Object Lock default retention of `retention_days` (90 by default)
   to every object it receives, and those versions cannot be deleted until it
   expires. Because this runbook targets accounts you intend to tear down, the
   example file already sets `disable_audit_default_retention = true`, so a
   copy-as-is `deploy/regional/terraform.tfvars` starts with the rule omitted.
   To keep the COMPLIANCE default retention instead, set it to false or delete
   the line before your first apply. It is accepted only with `stage = "dev"`
   and is rejected in staging and production, so remove it if you repurpose the
   file for another stage. It omits only the bucket default retention, so
   **objects written afterwards** carry no automatic retain-until date. Object
   Lock stays enabled on the bucket, versioning and audit sync are unchanged,
   CloudWatch Logs retention still follows `retention_days`, and **object
   versions already written keep the retention they were given** — turning the
   omission on after objects exist does not unlock existing audit evidence, so
   decide before your first apply rather than later. Confirm the
   plan shows only an in-place update to
   `aws_s3_bucket_object_lock_configuration.audit` and no bucket replacement.
   This setting alone does not make `destroy` succeed: the audit bucket has no
   `force_destroy`, so you must still empty it yourself, which this setting
   makes possible for the objects written after it is applied. A deployment
   using it does not reproduce the immutability that staging and production
   rely on, so do not use one to verify audit-retention behaviour.

   **Seed published-content fixtures manually before content tests.** A new
   content bucket has no sample skills, SOPs or notifications. Follow
   [manual personal-dev content seeding](seed-dev-content.md) to obtain upload
   approval, publish harmless test objects to the verified source prefixes, and
   verify S3 Files visibility plus both skill-link directories. Use the content
   bucket, not the audit bucket; do not give tasks publisher permissions. Testing
   in an investigation and deleting fixtures need their own approvals.

6. **Configure CLI.** Run `make build-cli` (and optionally `make install-cli`); install `session-manager-plugin`. For a development provider other than CLI defaults, explicitly supply the contributor's base URL, realm and client ID. Use isolated `XDG_CONFIG_HOME` and `XDG_CACHE_HOME` for dev so an existing staging config/token cannot be reused:

   ```bash
    rosa-boundary config init --name personal-dev \
      --keycloak-url "$KEYCLOAK_BASE_URL" --realm "$REALM" --client-id "$CLIENT_ID" \
      --account-id "$ACCOUNT" --region "$REGION" --project rosa-boundary --environment dev
    rosa-boundary config get --profile personal-dev
   ```

   Discovery writes `config.yaml` under the selected XDG config directory. Verify its Lambda, invoker/SRE role ARNs and EFS filesystem belong to **your** account, and its region/ECS cluster and OIDC settings match the intended stack; do not copy another person's config. See [user access guide](user-access-guide.md) for manual configuration or troubleshooting.

7. **Validate on an approved cluster** (with explicit approval to create an investigation). Authenticate as the SRE user, choose a unique investigation ID, bound the task lifetime, and record the task ID:

   ```bash
    CLUSTER_ID="approved-cluster-id"; INV_ID="unique-smoke-test-id"
    rosa-boundary --profile personal-dev login
    rosa-boundary --profile personal-dev session create "$CLUSTER_ID" --investigation-id "$INV_ID" --session-timeout 15m
    SESSION_ID="session-id-from-start"
    rosa-boundary --profile personal-dev session join "$SESSION_ID"
   # In task: printf 'boundary smoke test\n' > ~/boundary-smoke-test.txt ; exit
    rosa-boundary --profile personal-dev session close "$SESSION_ID" --wait
   # Verify CloudWatch session logs, container sync status, and S3 marker object
   # with a separately authorized audit-reader identity.
    rosa-boundary --profile personal-dev investigation close "$CLUSTER_ID" "$INV_ID" --dry-run
    rosa-boundary --profile personal-dev investigation close "$CLUSTER_ID" "$INV_ID" --yes --wait
   ```

    `exit` only disconnects ECS Exec; `session close --wait` does not prove S3 sync succeeded. Verify evidence *before* closure, do not use `--force` to skip stopping, and report any incomplete cleanup. See the [investigation workflow](investigation-workflow.md) for audit and recovery details.

Check the current [account README](../../deploy/account/README.md), [network root](../../deploy/network/), and [regional Makefile](../../deploy/regional/Makefile) before deployment. This runbook is the procedure for local dev; the [regional README](../../deploy/regional/README.md) summarizes ownership and safety checks.
