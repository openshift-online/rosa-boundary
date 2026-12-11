# Production workspace definitions for the rosa_trusted_actions module in
# main.tf. Promote a prod container_image pin by editing this file deliberately.

locals {
  prod_workspaces = {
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
      remote_state_consumer_workspaces = ["rosa-trusted-actions-prod-us-east-1"]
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
      # Manual apply gate until prod DNS is ready and container_image digest is pinned.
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
          description = "Must match the global workspace's s3_bucket_name_suffix."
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
          description = "Complete application config file (config.yaml) uploaded to S3. Prod OCM/Backplane use non-stage base URLs."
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
          key         = "db_bootstrap_lambda_image"
          value       = ""
          category    = "terraform"
          description = "Empty for prod, which uses SQLite (enable_aurora = false); use an ECR @sha256 digest when Aurora is enabled."
        }
      ]
    }
  }
}
