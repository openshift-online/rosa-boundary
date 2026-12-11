terraform {
  cloud {
    organization = "hp-platform-engineering"
    workspaces {
      name = "rosa-boundary-monitoring-aws-creds"
    }
  }
}
