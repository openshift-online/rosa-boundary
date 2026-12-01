# Historical record: Lambda ZIP-to-image migration

> **Retired 2026-12-01. This is history, not an operator procedure.** The
> former Quay pull-through-cache and workstation cache-seeding steps below have
> been removed. Do not run commands copied from an older version of this page.

The old migration procedure staged a Quay image in an ECR pull-through cache
before switching the `create-investigation` Lambda from ZIP packaging to an
image. The current image path uses the ordinary account-local ECR repository
and a Git-managed immutable `lambda_image_tag`; see [Staging Deployment](../staging-deployment.md)
for HCP delivery and [Regional Terraform](../../deploy/regional/README.md) for
the state boundary and artifact checks.

## State-move warning

Earlier versions of this page included `terraform state mv` commands for
specific historical resource addresses. They are not a general migration
procedure and must not be reused. Any state move or packaging change against
an existing Lambda needs its own change-specific state backup, apply freeze,
exact address inventory, and reviewed plan in the owning workspace. Coordinate
with the regional and account owners; this historical page is not approval to
change or move live state.

## Supported packaging and recovery paths

- **Local development:** ZIP packaging remains supported. The Terraform
  `lambda_package_type` default is `Zip`; the [Lambda Makefile](../../lambda/create-investigation/Makefile)
  builds the ZIP and its Linux-compatible dependencies. The regional Makefile
  runs that build before its `apply` target.
- **HCP Terraform:** the checked-in workspace declarations select Image
  packaging with an ordinary regional ECR image and immutable commit-SHA pin
  in [`hcp-terraform/rosa-boundary/main.tf`](../../hcp-terraform/rosa-boundary/main.tf).
  These declarations do not prove effective live workspace values or a
  successful deployment. Verify the HCP settings and run, and confirm the
  artifact and a rollback image are available in every target account and Region
  before changing a pin.
- **Deleted deployed image:** use the separately reviewed [deleted-image
  recovery runbook](recover-deleted-lambda-image.md). It covers approved
  break-glass restoration and Terraform reconciliation; it is not the retired
  cache-seeding procedure.
