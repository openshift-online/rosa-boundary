terraform {
  required_version = ">= 1.15, < 2.0"
  required_providers {
    tfe = {
      source  = "hashicorp/tfe"
      version = "0.84.0"
    }
  }
}

provider "tfe" {
  organization = "hp-platform-engineering"
}

module "rosa_trusted_actions" {
  source  = "app.terraform.io/hp-platform-engineering/workspaces/tfe"
  version = "0.0.23"

  organization      = "hp-platform-engineering"
  project_name      = "rosa-trusted-actions"
  meta_project_name = "meta-rosa"
  notification_url  = var.notification_url

  notification = {
    triggers = [
      "run:needs_attention",
      "run:errored",
      "assessment:check_failure",
      "assessment:drifted",
      "assessment:failed",
    ]
  }

  workspaces = {
    # ── Global workspace ───────────────────────────────────────────────────────
    # Run once per account before any regional workspace.
    # Manages: IAM, Secrets Manager, ACM validation CNAME.
    # Outputs are consumed directly by regional workspaces via terraform_remote_state.
    rosa-trusted-actions-global = {
      terraform_version      = "1.17.1"
      auto_apply             = true
      auto_apply_run_trigger = true
      working_directory      = "components/trusted-actions/terraform/global"
      github_repo_org        = "openshift-online"
      github_repo_name       = "rosa-boundary"
      variable_set_names     = ["rosa-trusted-actions-rosa-boundary-stage-rosa-trusted-actions-aws-dynamic-creds"]
      # Lets the regional workspace read this workspace's outputs via
      # terraform_remote_state — required for the regional root's
      # terraform_remote_state block to resolve ARNs/bucket names.
      remote_state_consumer_workspaces = ["rosa-trusted-actions-stage", "rosa-trusted-actions-stage-us-west-2"]
      variables = [
        {
          key         = "aws_region"
          value       = "us-east-1"
          category    = "terraform"
          description = "Provider region for the global workspace."
        },
        {
          key      = "environment"
          value    = "stage"
          category = "terraform"
        },
        {
          key      = "s3_bucket_name_suffix"
          value    = "rosa-trusted-actions"
          category = "terraform"
        },
        {
          key         = "public_zone",
          value       = "dev0.rosav1.devshift.net",
          category    = "terraform",
          description = "The public hosted zone to create for certificate creation"
        },
        {
          key         = "internal_fqdn"
          value       = "rosa-trusted-actions.dev0.rosav1.devshift.net"
          category    = "terraform"
          description = "Used only to obtain the ACM validation CNAME token. Must match all regional workspaces."
        },
        {
          key      = "default_tags"
          value    = <<-EOT
            {
              app-code               = "UNKNOWN"
              cost-center            = "732"
              managed_by_integration = "rosa-trusted-actions"
              owner                  = "app-sre"
              service-name           = "rosa-infra"
              service-phase          = "stage"
            }
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key      = "ignored_tag_keys"
          value    = <<-EOT
            [
              "app",
              "organization",
            ]
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key         = "db_bootstrap_lambda_image"
          value       = "150100906299.dkr.ecr.us-east-1.amazonaws.com/rosa-trusted-actions/rosa-trusted-actions-lambda@sha256:feb466f078c5989b474149aa6337fb0549d052849227fae88fca1efbed786df1"
          category    = "terraform"
          description = "Digest-pinned ECR image for the db-bootstrap-orchestrator Lambda. Use the approved Konflux release's digest in this account and region; Lambda cannot pull directly from quay. Required in every apply, even when db_bootstrap_enabled = false, because Terraform always manages the function. Replace the placeholder with a valid @sha256 digest before applying."
        },
        # public_zone_id: add when the public apex zone is available.
        # {
        #   key      = "public_zone_id"
        #   value    = "Z0123456789ABCDEF"
        #   category = "terraform"
        # },
      ]
    }

    # ── Regional workspace: us-east-1 stage ────────────────────────────────────
    # Apply after rosa-trusted-actions-global.
    # IAM ARNs and the Secrets Manager ARN are read directly from the global
    # workspace state via terraform_remote_state — no manual copying. This
    # workspace creates separate application/audit and config buckets;
    # s3_bucket_name_suffix must match the global workspace so its IAM patterns
    # cover both names.
    rosa-trusted-actions-stage = {
      terraform_version      = "1.17.1"
      auto_apply             = true
      auto_apply_run_trigger = true
      working_directory      = "components/trusted-actions/terraform/regional"
      github_repo_org        = "openshift-online"
      github_repo_name       = "rosa-boundary"
      # Queues a regional run whenever the global workspace applies
      # successfully (module-managed run trigger, resolved by name since
      # it's a sibling workspace in this same module invocation).
      source_workspaces  = ["rosa-trusted-actions-global"]
      variable_set_names = ["rosa-trusted-actions-rosa-boundary-stage-rosa-trusted-actions-aws-dynamic-creds"]
      variables = [
        {
          key         = "aws_region"
          value       = var.aws_region
          category    = "terraform"
          description = "AWS region for this deployment."
        },
        {
          key      = "environment"
          value    = "stage"
          category = "terraform"
        },
        {
          key         = "s3_bucket_name_suffix"
          value       = "rosa-trusted-actions"
          category    = "terraform"
          description = "Must match the global workspace's s3_bucket_name_suffix; it builds this region's application/audit and config bucket names."
        },
        {
          key      = "vpc_id"
          value    = "vpc-008ef33919b443f10"
          category = "terraform"
        },
        {
          key      = "private_subnet_ids"
          value    = jsonencode(["subnet-0042826174855e520", "subnet-0f9392e3159168d6f"])
          category = "terraform"
          hcl      = true
        },
        {
          key      = "container_image"
          value    = "quay.io/redhat-user-workloads/rosa-tenant/rosa-trusted-actions@sha256:751406397f11c428b549bde42ebe2b2c923e11414eb7ef4fd45883a5b1e32978"
          category = "terraform"
        },
        {
          key         = "app_config"
          value       = <<-YAML
            actions:
              # allowed_cluster_regions is deliberately unset: actions reach
              # clusters in every region, as they did before the setting
              # existed. Add it (e.g. [${var.aws_region}]) only as a decision
              # to confine this deployment.
              allowed_namespaces:
                - default
                - kube-node-lease
                - kube-public
                - kube-system
                - openshift
                - openshift-addon-operator
                - openshift-apiserver
                - openshift-apiserver-operator
                - openshift-aqua
                - openshift-authentication
                - openshift-authentication-operator
                - openshift-backplane
                - openshift-backplane-ai-agent
                - openshift-backplane-cee
                - openshift-backplane-csa
                - openshift-backplane-cse
                - openshift-backplane-csm
                - openshift-backplane-managed-scripts
                - openshift-backplane-mcs-tier-two
                - openshift-backplane-mobb
                - openshift-backplane-rta
                - openshift-backplane-sdcicd
                - openshift-backplane-srep
                - openshift-backplane-srep-ro
                - openshift-backplane-tam
                - openshift-catalogd
                - openshift-cloud-controller-manager
                - openshift-cloud-controller-manager-operator
                - openshift-cloud-credential-operator
                - openshift-cloud-ingress-operator
                - openshift-cloud-network-config-controller
                - openshift-cloud-platform-infra
                - openshift-cluster-csi-drivers
                - openshift-cluster-machine-approver
                - openshift-cluster-node-tuning-operator
                - openshift-cluster-olm-operator
                - openshift-cluster-samples-operator
                - openshift-cluster-storage-operator
                - openshift-cluster-version
                - openshift-codeready-workspaces
                - openshift-config
                - openshift-config-managed
                - openshift-config-operator
                - openshift-console
                - openshift-console-operator
                - openshift-console-user-settings
                - openshift-controller-manager
                - openshift-controller-manager-operator
                - openshift-customer-monitoring
                - openshift-deployment-validation-operator
                - openshift-dns
                - openshift-dns-operator
                - openshift-etcd
                - openshift-etcd-operator
                - openshift-host-network
                - openshift-image-registry
                - openshift-infra
                - openshift-ingress
                - openshift-ingress-canary
                - openshift-ingress-operator
                - openshift-insights
                - openshift-kni-infra
                - openshift-kube-apiserver
                - openshift-kube-apiserver-operator
                - openshift-kube-controller-manager
                - openshift-kube-controller-manager-operator
                - openshift-kube-scheduler
                - openshift-kube-scheduler-operator
                - openshift-kube-storage-version-migrator
                - openshift-kube-storage-version-migrator-operator
                - openshift-logging
                - openshift-machine-api
                - openshift-machine-config-operator
                - openshift-managed-node-metadata-operator
                - openshift-managed-upgrade-operator
                - openshift-marketplace
                - openshift-monitoring
                - openshift-multus
                - openshift-must-gather-operator
                - openshift-network-console
                - openshift-network-diagnostics
                - openshift-network-node-identity
                - openshift-network-operator
                - openshift-node
                - openshift-nutanix-infra
                - openshift-oauth-apiserver
                - openshift-observability-operator
                - openshift-ocm-agent-operator
                - openshift-openstack-infra
                - openshift-operator-controller
                - openshift-operator-lifecycle-manager
                - openshift-operators
                - openshift-operators-redhat
                - openshift-osd-metrics
                - openshift-ovirt-infra
                - openshift-ovn-kubernetes
                - openshift-package-operator
                - openshift-rbac-permissions
                - openshift-route-controller-manager
                - openshift-route-monitor-operator
                - openshift-security
                - openshift-service-ca
                - openshift-service-ca-operator
                - openshift-splunk-forwarder-operator
                - openshift-user-workload-monitoring
                - openshift-validation-webhook
                - openshift-velero
                - openshift-vsphere-infra
              read_secrets:
                - openshift-config/pull-secret
              write_secrets: []
            ocm:
              base_url: https://api.stage.openshift.com
              client_id: ${var.ocm_client_id_stage}
            backplane:
              base_url: https://api.stage.backplane.openshift.com
              client_id: ${var.backplane_client_id_stage}
            roles:
              - id: SREP
                amsResource: BackplaneOsdSrepResource
              - id: ConfigurationAnomalyDetection
                amsResource: BackplaneOsdCadResource
              - id: ROSAAiAgent
                amsResource: BackplaneOsdAiAgentResource
            workers:
              concurrency: 4
              poll_interval: 5s
              execution_timeout: 2m
          YAML
          category    = "terraform"
          description = "Complete application config file (config.yaml) uploaded to the dedicated regional config bucket with Object Lock disabled. The Go loader applies env-over-file precedence, so settings here must not also be env vars on the task definition."
        },
        {
          key         = "internal_fqdn"
          value       = "rosa-trusted-actions.dev0.rosav1.devshift.net"
          category    = "terraform"
          description = "Private FQDN — must match the value in the global workspace."
        },
        {
          key      = "default_tags"
          value    = <<-EOT
            {
              app-code               = "UNKNOWN"
              cost-center            = "732"
              managed_by_integration = "rosa-trusted-actions"
              owner                  = "app-sre"
              service-name           = "rosa-infra"
              service-phase          = "stage"
            }
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key      = "ignored_tag_keys"
          value    = <<-EOT
            [
              "app",
              "organization",
            ]
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key         = "db_engine_version"
          value       = "16.15"
          category    = "terraform"
          description = "Aurora PostgreSQL engine version, pinned. Must match a version the regional root's default db_instance_class supports."
        },
        {
          key         = "db_instance_class"
          value       = "db.t4g.medium"
          category    = "terraform"
          description = "Aurora instance class for each cluster instance."
        },
        {
          key         = "enable_aurora"
          value       = "true"
          category    = "terraform"
          description = "Enable Aurora PostgreSQL + IAM DB auth for this regional deployment."
        },
        {
          key         = "db_bootstrap_enabled"
          value       = "false"
          category    = "terraform"
          description = "Steady state after the cutover: the bootstrap has been applied, so the invocation resource is gone. The orchestrator function, its role and the lock table remain but are inert. Flip back to true only for a rebuilt cluster or a new cutover."
        },
        {
          key         = "db_bootstrap_lambda_image"
          value       = "150100906299.dkr.ecr.us-east-1.amazonaws.com/rosa-trusted-actions/rosa-trusted-actions-lambda@sha256:feb466f078c5989b474149aa6337fb0549d052849227fae88fca1efbed786df1"
          category    = "terraform"
          description = "Digest-pinned ECR image for the db-bootstrap-orchestrator Lambda. Use the approved Konflux release's digest in this account and region; Lambda cannot pull directly from quay. Required in every apply, even when db_bootstrap_enabled = false, because Terraform always manages the function. Replace the placeholder with a valid @sha256 digest before applying."
        },
        {
          key         = "db_bootstrap_desired_count"
          value       = "2"
          category    = "terraform"
          description = "ECS service desired count while db_bootstrap_enabled = true. Defaults to the steady-state count so enabling the bootstrap never stops a running service; set 0 only for a greenfield deployment that must hold at zero tasks until the bootstrap is verified."
        },
        {
          key         = "hcp_apply_role_arn"
          value       = "arn:aws:iam::150100906299:role/hcp-tf-rosa-trusted-actions-apply"
          category    = "terraform"
          description = "The HCP dynamic-credential apply role for this workspace (created by hcp-terraform/aws-creds/rosa-boundary-stage). Grants the resource-based lambda:InvokeFunction permission on the db-bootstrap-orchestrator function so aws_lambda_invocation can run from HCP applies. It carries AdministratorAccess (module default), so the grant is documentation-of-intent more than a gate; keep it pinned to the exact role."
        },
      ]
    }

    # ── Regional workspace: us-west-2 stage ────────────────────────────────────
    # ROSAENG-76798: syncs TA stage topology with Boundary's two-region stage
    # (rosa-boundary-stage-regional-us-west-2). Reuses the stage global
    # workspace's IAM/Secrets outputs via terraform_remote_state, exactly like
    # the us-east-1 regional. Networking comes from Boundary's stage us-west-2
    # network (rosa-boundary-stage-network-us-west-2, vpc-0542b778bebc15361).
    rosa-trusted-actions-stage-us-west-2 = {
      terraform_version      = "1.17.1"
      auto_apply             = true
      auto_apply_run_trigger = true
      working_directory      = "components/trusted-actions/terraform/regional"
      github_repo_org        = "openshift-online"
      github_repo_name       = "rosa-boundary"
      source_workspaces      = ["rosa-trusted-actions-global"]
      variable_set_names     = ["rosa-trusted-actions-rosa-boundary-stage-rosa-trusted-actions-aws-dynamic-creds"]
      variables = [
        {
          key         = "aws_region"
          value       = "us-west-2"
          category    = "terraform"
          description = "AWS region for this deployment."
        },
        {
          key      = "environment"
          value    = "stage"
          category = "terraform"
        },
        {
          key         = "s3_bucket_name_suffix"
          value       = "rosa-trusted-actions"
          category    = "terraform"
          description = "Must match the global workspace's s3_bucket_name_suffix; it builds this region's application/audit and config bucket names."
        },
        {
          key      = "vpc_id"
          value    = "vpc-0542b778bebc15361"
          category = "terraform"
        },
        {
          key      = "private_subnet_ids"
          value    = jsonencode(["subnet-0d5fca0e91bca08c4", "subnet-01c983035ca092c38"])
          category = "terraform"
          hcl      = true
        },
        {
          key      = "container_image"
          value    = "quay.io/redhat-user-workloads/rosa-tenant/rosa-trusted-actions@sha256:751406397f11c428b549bde42ebe2b2c923e11414eb7ef4fd45883a5b1e32978"
          category = "terraform"
        },
        {
          key         = "app_config"
          value       = <<-YAML
            actions:
              # allowed_cluster_regions is deliberately unset: actions reach
              # clusters in every region, as they did before the setting
              # existed. Add it (e.g. [us-west-2]) only as a decision
              # to confine this deployment.
              allowed_namespaces:
                - default
                - kube-node-lease
                - kube-public
                - kube-system
                - openshift
                - openshift-addon-operator
                - openshift-apiserver
                - openshift-apiserver-operator
                - openshift-aqua
                - openshift-authentication
                - openshift-authentication-operator
                - openshift-backplane
                - openshift-backplane-ai-agent
                - openshift-backplane-cee
                - openshift-backplane-csa
                - openshift-backplane-cse
                - openshift-backplane-csm
                - openshift-backplane-managed-scripts
                - openshift-backplane-mcs-tier-two
                - openshift-backplane-mobb
                - openshift-backplane-rta
                - openshift-backplane-sdcicd
                - openshift-backplane-srep
                - openshift-backplane-srep-ro
                - openshift-backplane-tam
                - openshift-catalogd
                - openshift-cloud-controller-manager
                - openshift-cloud-controller-manager-operator
                - openshift-cloud-credential-operator
                - openshift-cloud-ingress-operator
                - openshift-cloud-network-config-controller
                - openshift-cloud-platform-infra
                - openshift-cluster-csi-drivers
                - openshift-cluster-machine-approver
                - openshift-cluster-node-tuning-operator
                - openshift-cluster-olm-operator
                - openshift-cluster-samples-operator
                - openshift-cluster-storage-operator
                - openshift-cluster-version
                - openshift-codeready-workspaces
                - openshift-config
                - openshift-config-managed
                - openshift-config-operator
                - openshift-console
                - openshift-console-operator
                - openshift-console-user-settings
                - openshift-controller-manager
                - openshift-controller-manager-operator
                - openshift-customer-monitoring
                - openshift-deployment-validation-operator
                - openshift-dns
                - openshift-dns-operator
                - openshift-etcd
                - openshift-etcd-operator
                - openshift-host-network
                - openshift-image-registry
                - openshift-infra
                - openshift-ingress
                - openshift-ingress-canary
                - openshift-ingress-operator
                - openshift-insights
                - openshift-kni-infra
                - openshift-kube-apiserver
                - openshift-kube-apiserver-operator
                - openshift-kube-controller-manager
                - openshift-kube-controller-manager-operator
                - openshift-kube-scheduler
                - openshift-kube-scheduler-operator
                - openshift-kube-storage-version-migrator
                - openshift-kube-storage-version-migrator-operator
                - openshift-logging
                - openshift-machine-api
                - openshift-machine-config-operator
                - openshift-managed-node-metadata-operator
                - openshift-managed-upgrade-operator
                - openshift-marketplace
                - openshift-monitoring
                - openshift-multus
                - openshift-must-gather-operator
                - openshift-network-console
                - openshift-network-diagnostics
                - openshift-network-node-identity
                - openshift-network-operator
                - openshift-node
                - openshift-nutanix-infra
                - openshift-oauth-apiserver
                - openshift-observability-operator
                - openshift-ocm-agent-operator
                - openshift-openstack-infra
                - openshift-operator-controller
                - openshift-operator-lifecycle-manager
                - openshift-operators
                - openshift-operators-redhat
                - openshift-osd-metrics
                - openshift-ovirt-infra
                - openshift-ovn-kubernetes
                - openshift-package-operator
                - openshift-rbac-permissions
                - openshift-route-controller-manager
                - openshift-route-monitor-operator
                - openshift-security
                - openshift-service-ca
                - openshift-service-ca-operator
                - openshift-splunk-forwarder-operator
                - openshift-user-workload-monitoring
                - openshift-validation-webhook
                - openshift-velero
                - openshift-vsphere-infra
              read_secrets:
                - openshift-config/pull-secret
              write_secrets: []
            ocm:
              base_url: https://api.stage.openshift.com
              client_id: ${var.ocm_client_id_stage}
            backplane:
              base_url: https://api.stage.backplane.openshift.com
              client_id: ${var.backplane_client_id_stage}
            roles:
              - id: SREP
                amsResource: BackplaneOsdSrepResource
              - id: ConfigurationAnomalyDetection
                amsResource: BackplaneOsdCadResource
              - id: ROSAAiAgent
                amsResource: BackplaneOsdAiAgentResource
            workers:
              concurrency: 4
              poll_interval: 5s
              execution_timeout: 2m
          YAML
          category    = "terraform"
          description = "Complete application config file (config.yaml) uploaded to the dedicated regional config bucket with Object Lock disabled. The Go loader applies env-over-file precedence, so settings here must not also be env vars on the task definition."
        },
        {
          key         = "internal_fqdn"
          value       = "rosa-trusted-actions.dev0.rosav1.devshift.net"
          category    = "terraform"
          description = "Private FQDN — must match the value in the global workspace."
        },
        {
          key      = "default_tags"
          value    = <<-EOT
            {
              app-code               = "UNKNOWN"
              cost-center            = "732"
              managed_by_integration = "rosa-trusted-actions"
              owner                  = "app-sre"
              service-name           = "rosa-infra"
              service-phase          = "stage"
            }
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key      = "ignored_tag_keys"
          value    = <<-EOT
            [
              "app",
              "organization",
            ]
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key         = "lambda_ecr_destination_source_region"
          value       = "us-east-1"
          category    = "terraform"
          description = "Opt in to managing this region's Lambda ECR destination. Replication from the us-east-1 source may create it first with default settings; Terraform imports it into the managed configuration (immutable tags, scan-on-push, 25-image retention). Leave empty in us-east-1, where the global root owns the source repository."
        },
        {
          key         = "enable_aurora"
          value       = "true"
          category    = "terraform"
          description = "Enable Aurora PostgreSQL + IAM DB auth for this regional deployment."
        },
        {
          key         = "db_bootstrap_enabled"
          value       = "false"
          category    = "terraform"
          description = "Steady state: same contract as the us-east-1 regional. Only apply this flip after this region's bootstrap invocation has succeeded; the orchestrator function, its role and the lock table remain but are inert."
        },
        {
          key         = "db_bootstrap_lambda_image"
          value       = "150100906299.dkr.ecr.us-west-2.amazonaws.com/rosa-trusted-actions/rosa-trusted-actions-lambda@sha256:feb466f078c5989b474149aa6337fb0549d052849227fae88fca1efbed786df1"
          category    = "terraform"
          description = "Digest-pinned ECR image for this region's Lambda. The image is replicated asynchronously from us-east-1 with no backfill, so allow time after release before applying. Pin the replicated @sha256 digest; replace the placeholder first."
        },
        {
          key         = "db_bootstrap_desired_count"
          value       = "2"
          category    = "terraform"
          description = "ECS service desired count while the bootstrap gate is on; matches the steady-state count so enabling the gate never stops a running service."
        },
        {
          key         = "hcp_apply_role_arn"
          value       = "arn:aws:iam::150100906299:role/hcp-tf-rosa-trusted-actions-apply"
          category    = "terraform"
          description = "Same HCP apply role as the us-east-1 regional; grants lambda:InvokeFunction on this region's db-bootstrap-orchestrator for aws_lambda_invocation from HCP applies."
        },
      ]
    }

    # ── Global workspace: prod (514903006123) ──────────────────────────────────
    # IAM + Secrets + ACM validation CNAME for the prod account. Apply once
    # before rosa-trusted-actions-prod-us-east-1. Separate from the stage global because
    # IAM roles/policies are account-scoped and live in disjoint AWS accounts.
    rosa-trusted-actions-prod-global = {
      terraform_version = "1.17.1"
      # Manual apply gate until prod DNS (public_zone/internal_fqdn) and the
      # in-cloud prod credentials are confirmed present in the workspace.
      auto_apply                       = false
      auto_apply_run_trigger           = false
      working_directory                = "components/trusted-actions/terraform/global"
      github_repo_org                  = "openshift-online"
      github_repo_name                 = "rosa-boundary"
      variable_set_names               = ["rosa-trusted-actions-rosa-boundary-prod-rosa-trusted-actions-aws-dynamic-creds"]
      remote_state_consumer_workspaces = ["rosa-trusted-actions-prod-us-east-1", "rosa-trusted-actions-prod-us-west-2"]
      variables = [
        {
          key         = "aws_region"
          value       = "us-east-1"
          category    = "terraform"
          description = "Provider region for the global workspace."
        },
        {
          key      = "environment"
          value    = "prod"
          category = "terraform"
        },
        {
          key      = "s3_bucket_name_suffix"
          value    = "rosa-trusted-actions"
          category = "terraform"
        },
        {
          key         = "public_zone",
          value       = "rosav1.devshift.net",
          category    = "terraform",
          description = "The public hosted zone to create for certificate creation"
        },
        {
          key         = "internal_fqdn"
          value       = "rosa-trusted-actions.rosav1.devshift.net"
          category    = "terraform"
          description = "Prod internal FQDN (Private Hosted Zone name). Must match rosa-trusted-actions-prod-us-east-1. Leave empty until DNS is ready."
        },
        {
          key      = "default_tags"
          value    = <<-EOT
            {
              owner         = "app-sre"
              service-phase = "prod"
            }
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key      = "ignored_tag_keys"
          value    = <<-EOT
            [
              "app",
              "app-code",
              "cost-center",
              "managed_by_integration",
              "organization",
            ]
          EOT
          category = "terraform"
          hcl      = true
        },
      ]
    }

    # ── Regional workspace: us-east-1 prod (514903006123) ───────────────────────
    # Reuses rosa-boundary-prod's VPC (vpc-0f7b78f35f6edd98b) in the same account/region
    # as boundary prod Region A. Prod-global must be applied first so
    # terraform_remote_state can read IAM ARNs and the Secrets Manager ARN.
    rosa-trusted-actions-prod-us-east-1 = {
      terraform_version = "1.17.1"
      # Manual apply gate for the production PostgreSQL cutover; keep disabled
      # until DNS, reviewed plans, and both application and Lambda image pins are ready.
      auto_apply             = false
      auto_apply_run_trigger = false
      working_directory      = "components/trusted-actions/terraform/regional"
      github_repo_org        = "openshift-online"
      github_repo_name       = "rosa-boundary"
      source_workspaces      = ["rosa-trusted-actions-prod-global"]
      variable_set_names     = ["rosa-trusted-actions-rosa-boundary-prod-rosa-trusted-actions-aws-dynamic-creds"]
      variables = [
        {
          key         = "aws_region"
          value       = "us-east-1"
          category    = "terraform"
          description = "AWS region for this deployment — prod Region A."
        },
        {
          key      = "environment"
          value    = "prod"
          category = "terraform"
        },
        {
          key         = "s3_bucket_name_suffix"
          value       = "rosa-trusted-actions"
          category    = "terraform"
          description = "Must match the global workspace's s3_bucket_name_suffix; it builds this region's application/audit and config bucket names."
        },
        {
          key         = "global_workspace_name"
          value       = "rosa-trusted-actions-prod-global"
          category    = "terraform"
          description = "Reads IAM/Secrets outputs from the prod global workspace, not the stage one."
        },
        {
          key      = "vpc_id"
          value    = "vpc-0f7b78f35f6edd98b"
          category = "terraform"
        },
        {
          key      = "private_subnet_ids"
          value    = jsonencode(["subnet-07b28f6e5fb8d80c6", "subnet-0af708edfc074a605"])
          category = "terraform"
          hcl      = true
        },
        {
          key         = "app_config"
          value       = <<-YAML
            actions:
              # allowed_cluster_regions is deliberately unset: actions reach
              # clusters in every region, as they did before the setting
              # existed. Add it (e.g. [${var.aws_region}]) only as a decision
              # to confine this deployment.
              allowed_namespaces:
                - default
                - kube-node-lease
                - kube-public
                - kube-system
                - openshift
                - openshift-addon-operator
                - openshift-apiserver
                - openshift-apiserver-operator
                - openshift-aqua
                - openshift-authentication
                - openshift-authentication-operator
                - openshift-backplane
                - openshift-backplane-ai-agent
                - openshift-backplane-cee
                - openshift-backplane-csa
                - openshift-backplane-cse
                - openshift-backplane-csm
                - openshift-backplane-managed-scripts
                - openshift-backplane-mcs-tier-two
                - openshift-backplane-mobb
                - openshift-backplane-rta
                - openshift-backplane-sdcicd
                - openshift-backplane-srep
                - openshift-backplane-srep-ro
                - openshift-backplane-tam
                - openshift-catalogd
                - openshift-cloud-controller-manager
                - openshift-cloud-controller-manager-operator
                - openshift-cloud-credential-operator
                - openshift-cloud-ingress-operator
                - openshift-cloud-network-config-controller
                - openshift-cloud-platform-infra
                - openshift-cluster-csi-drivers
                - openshift-cluster-machine-approver
                - openshift-cluster-node-tuning-operator
                - openshift-cluster-olm-operator
                - openshift-cluster-samples-operator
                - openshift-cluster-storage-operator
                - openshift-cluster-version
                - openshift-codeready-workspaces
                - openshift-config
                - openshift-config-managed
                - openshift-config-operator
                - openshift-console
                - openshift-console-operator
                - openshift-console-user-settings
                - openshift-controller-manager
                - openshift-controller-manager-operator
                - openshift-customer-monitoring
                - openshift-deployment-validation-operator
                - openshift-dns
                - openshift-dns-operator
                - openshift-etcd
                - openshift-etcd-operator
                - openshift-host-network
                - openshift-image-registry
                - openshift-infra
                - openshift-ingress
                - openshift-ingress-canary
                - openshift-ingress-operator
                - openshift-insights
                - openshift-kni-infra
                - openshift-kube-apiserver
                - openshift-kube-apiserver-operator
                - openshift-kube-controller-manager
                - openshift-kube-controller-manager-operator
                - openshift-kube-scheduler
                - openshift-kube-scheduler-operator
                - openshift-kube-storage-version-migrator
                - openshift-kube-storage-version-migrator-operator
                - openshift-logging
                - openshift-machine-api
                - openshift-machine-config-operator
                - openshift-managed-node-metadata-operator
                - openshift-managed-upgrade-operator
                - openshift-marketplace
                - openshift-monitoring
                - openshift-multus
                - openshift-must-gather-operator
                - openshift-network-console
                - openshift-network-diagnostics
                - openshift-network-node-identity
                - openshift-network-operator
                - openshift-node
                - openshift-nutanix-infra
                - openshift-oauth-apiserver
                - openshift-observability-operator
                - openshift-ocm-agent-operator
                - openshift-openstack-infra
                - openshift-operator-controller
                - openshift-operator-lifecycle-manager
                - openshift-operators
                - openshift-operators-redhat
                - openshift-osd-metrics
                - openshift-ovirt-infra
                - openshift-ovn-kubernetes
                - openshift-package-operator
                - openshift-rbac-permissions
                - openshift-route-controller-manager
                - openshift-route-monitor-operator
                - openshift-security
                - openshift-service-ca
                - openshift-service-ca-operator
                - openshift-splunk-forwarder-operator
                - openshift-user-workload-monitoring
                - openshift-validation-webhook
                - openshift-velero
                - openshift-vsphere-infra
              read_secrets:
                - openshift-config/pull-secret
              write_secrets: []
            ocm:
              base_url: https://api.openshift.com
              client_id: ${var.ocm_client_id_prod}
            backplane:
              base_url: https://api.backplane.openshift.com
              client_id: ${var.backplane_client_id_prod}
            roles:
              - id: SREP
                amsResource: BackplaneOsdSrepResource
              - id: ConfigurationAnomalyDetection
                amsResource: BackplaneOsdCadResource
              - id: ROSAAiAgent
                amsResource: BackplaneOsdAiAgentResource
            workers:
              concurrency: 4
              poll_interval: 5s
              execution_timeout: 2m
          YAML
          category    = "terraform"
          description = "Complete application config file (config.yaml) uploaded to the dedicated regional config bucket with Object Lock disabled. Prod OCM/Backplane use non-stage base URLs."
        },
        {
          key         = "internal_fqdn"
          value       = "rosa-trusted-actions.rosav1.devshift.net"
          category    = "terraform"
          description = "Prod Private Hosted Zone FQDN — must match rosa-trusted-actions-prod-global. Leave empty until DNS is ready."
        },
        {
          key      = "enable_worm"
          value    = "true"
          category = "terraform"
        },
        {
          key      = "retention_days"
          value    = "90"
          category = "terraform"
        },
        {
          key         = "cloudwatch_log_retention_days"
          value       = "90"
          category    = "terraform"
          description = "Keep production application CloudWatch logs at their existing 90-day retention."
        },
        {
          key      = "default_tags"
          value    = <<-EOT
            {
              owner         = "app-sre"
              service-phase = "prod"
            }
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key      = "ignored_tag_keys"
          value    = <<-EOT
            [
              "app",
              "app-code",
              "cost-center",
              "managed_by_integration",
              "organization",
            ]
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key         = "db_engine_version"
          value       = "16.15"
          category    = "terraform"
          description = "Pinned Aurora PostgreSQL engine version; verify it remains creatable in this region before applying."
        },
        {
          key         = "db_instance_class"
          value       = "db.t4g.medium"
          category    = "terraform"
          description = "Aurora instance class for each cluster instance."
        },
        {
          key         = "enable_aurora"
          value       = "true"
          category    = "terraform"
          description = "Enable Aurora PostgreSQL and IAM database authentication for production."
        },
        {
          key         = "db_deletion_protection"
          value       = "true"
          category    = "terraform"
          description = "Keep deletion protection enabled for the production Aurora cluster."
        },
        {
          key         = "db_skip_final_snapshot"
          value       = "false"
          category    = "terraform"
          description = "Retain a final snapshot if the production Aurora cluster is destroyed."
        },
        {
          key         = "db_bootstrap_enabled"
          value       = "false"
          category    = "terraform"
          description = "Keep true for the first PostgreSQL apply; set false only in a follow-up after the bootstrap invocation succeeds."
        },
        {
          key         = "db_bootstrap_lambda_image"
          value       = "514903006123.dkr.ecr.us-east-1.amazonaws.com/rosa-trusted-actions/rosa-trusted-actions-lambda@sha256:16b069a9a2a1c0420cc9246d87d39f891cf93a2792cdae256cd31e95d8a13450"
          category    = "terraform"
          description = "Production ECR image pinned by SHA-256 digest. Image availability is time-limited; apply within five days."
        },
        {
          key         = "db_bootstrap_desired_count"
          value       = "2"
          category    = "terraform"
          description = "Keep the existing service count while the bootstrap gate is enabled."
        },
        {
          key         = "hcp_apply_role_arn"
          value       = "arn:aws:iam::514903006123:role/hcp-tf-rosa-trusted-actions-apply"
          category    = "terraform"
          description = "Production HCP dynamic-credential apply role; grants this workspace permission to invoke its bootstrap Lambda."
        }
      ]
    }
    # ── Regional workspace: us-west-2 prod (514903006123) ───────────────────────
    # Reuses Boundary prod's VPC (vpc-0090f03fd69c0d808) and private subnets.
    # Prod-global must be applied first so terraform_remote_state can read IAM
    # ARNs and the Secrets Manager ARN.
    rosa-trusted-actions-prod-us-west-2 = {
      terraform_version = "1.17.1"
      # Manual apply gate for the production PostgreSQL bootstrap; keep disabled
      # until DNS, reviewed plans, and both application and Lambda image pins are ready.
      auto_apply             = false
      auto_apply_run_trigger = false
      working_directory      = "components/trusted-actions/terraform/regional"
      github_repo_org        = "openshift-online"
      github_repo_name       = "rosa-boundary"
      source_workspaces      = ["rosa-trusted-actions-prod-global"]
      variable_set_names     = ["rosa-trusted-actions-rosa-boundary-prod-rosa-trusted-actions-aws-dynamic-creds"]
      variables = [
        {
          key         = "aws_region"
          value       = "us-west-2"
          category    = "terraform"
          description = "AWS region for this deployment — prod Region B."
        },
        {
          key      = "environment"
          value    = "prod"
          category = "terraform"
        },
        {
          key         = "s3_bucket_name_suffix"
          value       = "rosa-trusted-actions"
          category    = "terraform"
          description = "Must match the global workspace's s3_bucket_name_suffix; it builds this region's application/audit and config bucket names."
        },
        {
          key         = "global_workspace_name"
          value       = "rosa-trusted-actions-prod-global"
          category    = "terraform"
          description = "Reads IAM/Secrets outputs from the prod global workspace, not the stage one."
        },
        {
          key         = "lambda_ecr_destination_source_region"
          value       = "us-east-1"
          category    = "terraform"
          description = "Adopt the destination repository that Boundary-owned ECR replication creates in us-west-2; image replication is asynchronous."
        },
        {
          key      = "vpc_id"
          value    = "vpc-0090f03fd69c0d808"
          category = "terraform"
        },
        {
          key      = "private_subnet_ids"
          value    = jsonencode(["subnet-00a1a8beebf302f1d", "subnet-02f15688a8ab8a8ab"])
          category = "terraform"
          hcl      = true
        },
        {
          key         = "app_config"
          value       = <<-YAML
            actions:
              # allowed_cluster_regions is deliberately unset: actions reach
              # clusters in every region, as they did before the setting
              # existed. Add it (e.g. [us-west-2]) only as a decision
              # to confine this deployment.
              allowed_namespaces:
                - default
                - kube-node-lease
                - kube-public
                - kube-system
                - openshift
                - openshift-addon-operator
                - openshift-apiserver
                - openshift-apiserver-operator
                - openshift-aqua
                - openshift-authentication
                - openshift-authentication-operator
                - openshift-backplane
                - openshift-backplane-ai-agent
                - openshift-backplane-cee
                - openshift-backplane-csa
                - openshift-backplane-cse
                - openshift-backplane-csm
                - openshift-backplane-managed-scripts
                - openshift-backplane-mcs-tier-two
                - openshift-backplane-mobb
                - openshift-backplane-rta
                - openshift-backplane-sdcicd
                - openshift-backplane-srep
                - openshift-backplane-srep-ro
                - openshift-backplane-tam
                - openshift-catalogd
                - openshift-cloud-controller-manager
                - openshift-cloud-controller-manager-operator
                - openshift-cloud-credential-operator
                - openshift-cloud-ingress-operator
                - openshift-cloud-network-config-controller
                - openshift-cloud-platform-infra
                - openshift-cluster-csi-drivers
                - openshift-cluster-machine-approver
                - openshift-cluster-node-tuning-operator
                - openshift-cluster-olm-operator
                - openshift-cluster-samples-operator
                - openshift-cluster-storage-operator
                - openshift-cluster-version
                - openshift-codeready-workspaces
                - openshift-config
                - openshift-config-managed
                - openshift-config-operator
                - openshift-console
                - openshift-console-operator
                - openshift-console-user-settings
                - openshift-controller-manager
                - openshift-controller-manager-operator
                - openshift-customer-monitoring
                - openshift-deployment-validation-operator
                - openshift-dns
                - openshift-dns-operator
                - openshift-etcd
                - openshift-etcd-operator
                - openshift-host-network
                - openshift-image-registry
                - openshift-infra
                - openshift-ingress
                - openshift-ingress-canary
                - openshift-ingress-operator
                - openshift-insights
                - openshift-kni-infra
                - openshift-kube-apiserver
                - openshift-kube-apiserver-operator
                - openshift-kube-controller-manager
                - openshift-kube-controller-manager-operator
                - openshift-kube-scheduler
                - openshift-kube-scheduler-operator
                - openshift-kube-storage-version-migrator
                - openshift-kube-storage-version-migrator-operator
                - openshift-logging
                - openshift-machine-api
                - openshift-machine-config-operator
                - openshift-managed-node-metadata-operator
                - openshift-managed-upgrade-operator
                - openshift-marketplace
                - openshift-monitoring
                - openshift-multus
                - openshift-must-gather-operator
                - openshift-network-console
                - openshift-network-diagnostics
                - openshift-network-node-identity
                - openshift-network-operator
                - openshift-node
                - openshift-nutanix-infra
                - openshift-oauth-apiserver
                - openshift-observability-operator
                - openshift-ocm-agent-operator
                - openshift-openstack-infra
                - openshift-operator-controller
                - openshift-operator-lifecycle-manager
                - openshift-operators
                - openshift-operators-redhat
                - openshift-osd-metrics
                - openshift-ovirt-infra
                - openshift-ovn-kubernetes
                - openshift-package-operator
                - openshift-rbac-permissions
                - openshift-route-controller-manager
                - openshift-route-monitor-operator
                - openshift-security
                - openshift-service-ca
                - openshift-service-ca-operator
                - openshift-splunk-forwarder-operator
                - openshift-user-workload-monitoring
                - openshift-validation-webhook
                - openshift-velero
                - openshift-vsphere-infra
              allowed_secrets: []
            ocm:
              base_url: https://api.openshift.com
              client_id: ${var.ocm_client_id_prod}
            backplane:
              base_url: https://api.backplane.openshift.com
              client_id: ${var.backplane_client_id_prod}
            roles:
              - id: SREP
                amsResource: BackplaneOsdSrepResource
              - id: ConfigurationAnomalyDetection
                amsResource: BackplaneOsdCadResource
              - id: ROSAAiAgent
                amsResource: BackplaneOsdAiAgentResource
            workers:
              concurrency: 4
              poll_interval: 5s
              execution_timeout: 2m
          YAML
          category    = "terraform"
          description = "Complete application config file (config.yaml) uploaded to the dedicated regional config bucket with Object Lock disabled. Prod OCM/Backplane use non-stage base URLs."
        },
        {
          key         = "internal_fqdn"
          value       = "rosa-trusted-actions.rosav1.devshift.net"
          category    = "terraform"
          description = "Prod Private Hosted Zone FQDN — must match rosa-trusted-actions-prod-global. Leave empty until DNS is ready."
        },
        {
          key      = "enable_worm"
          value    = "true"
          category = "terraform"
        },
        {
          key      = "retention_days"
          value    = "90"
          category = "terraform"
        },
        {
          key      = "default_tags"
          value    = <<-EOT
            {
              owner         = "app-sre"
              service-phase = "prod"
            }
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key      = "ignored_tag_keys"
          value    = <<-EOT
            [
              "app",
              "app-code",
              "cost-center",
              "managed_by_integration",
              "organization",
            ]
          EOT
          category = "terraform"
          hcl      = true
        },
        {
          key         = "db_engine_version"
          value       = "16.15"
          category    = "terraform"
          description = "Pinned Aurora PostgreSQL engine version; verify it remains creatable in this region before applying."
        },
        {
          key         = "db_instance_class"
          value       = "db.t4g.medium"
          category    = "terraform"
          description = "Aurora instance class for each cluster instance."
        },
        {
          key         = "enable_aurora"
          value       = "true"
          category    = "terraform"
          description = "Enable Aurora PostgreSQL and IAM database authentication for production."
        },
        {
          key         = "db_deletion_protection"
          value       = "true"
          category    = "terraform"
          description = "Keep deletion protection enabled for the production Aurora cluster."
        },
        {
          key         = "db_skip_final_snapshot"
          value       = "false"
          category    = "terraform"
          description = "Retain a final snapshot if the production Aurora cluster is destroyed."
        },
        {
          key         = "db_bootstrap_enabled"
          value       = "false"
          category    = "terraform"
          description = "Keep true for the first PostgreSQL apply; set false only in a follow-up after the bootstrap invocation succeeds."
        },
        {
          key         = "db_bootstrap_lambda_image"
          value       = "514903006123.dkr.ecr.us-west-2.amazonaws.com/rosa-trusted-actions/rosa-trusted-actions-lambda@sha256:16b069a9a2a1c0420cc9246d87d39f891cf93a2792cdae256cd31e95d8a13450"
          category    = "terraform"
          description = "Production ECR image pinned by SHA-256 digest. Verify the replicated digest exists in us-west-2 before applying; image availability is time-limited."
        },
        {
          key         = "db_bootstrap_desired_count"
          value       = "2"
          category    = "terraform"
          description = "Keep the existing service count while the bootstrap gate is enabled."
        },
        {
          key         = "hcp_apply_role_arn"
          value       = "arn:aws:iam::514903006123:role/hcp-tf-rosa-trusted-actions-apply"
          category    = "terraform"
          description = "Production HCP dynamic-credential apply role; grants this workspace permission to invoke its bootstrap Lambda."
        }
      ]
    }
  }
}

# ── State sharing ─────────────────────────────────────────────────────────────
# Grants the regional workspace read access to the global workspace's state
# via the module's own remote_state_consumer_workspaces field (see the global
# workspace definition above) rather than a second tfe_workspace_settings
# resource here, which would fight the module's tfe_workspace_settings.this
# for the same workspace and strand the setting on the next unrelated update.
