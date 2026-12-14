# PagerDuty HTTPS mock for personal dev

This standalone Terraform root deploys a synthetic PagerDuty REST endpoint and a
dedicated EventBridge bus in personal dev. It reuses the repository's
`pagerduty-intake` and `pagerduty-create-investigation` Terraform modules. The
mock, bus, intake and token parameter are in `aws_region`; the investigation
Lambda and existing EFS and audit bucket are in `investigation_region`. There is
no dependency on a PagerDuty account or partner bus.

The Lambda Function URL uses public HTTPS transport. Its only successful request
is an authenticated `GET /incidents/<incident>/alerts?limit=100&offset=0` or
`offset=100`. The first page has 100 synthetic alerts and `more: true`; only the
second page contains the synthetic `body.details.cluster_id`. That page reports
`body.details.region: us-west-2` so a successful creation in `investigation_region`
can verify that intake used the configured route. With a valid bearer token,
every other incident returns `404`. Missing, invalid or expired tokens return
`401`. Reserved concurrency is two; unauthenticated traffic can still reach and
consume that capacity. Use the URL only for the approved test window.

## Prepare and plan

Run the mock unit tests from the repository root:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s hack/pagerduty-mock -v
```

Use a fresh local Terraform state for this root and a unique mock stack prefix.
Set these environment variables using the approved personal-dev account and
existing resource ARNs. Use a fresh synthetic incident ID for each run so the
investigation is distinguishable from any earlier run on the same EFS.

| Variable (`TF_VAR_` prefix) | Example or meaning |
| --- | --- |
| `name` | `pd-mock-run01` |
| `aws_account_id` | Approved 12-digit personal-dev account ID |
| `aws_region` | `us-east-1` |
| `investigation_region` | `us-east-2` |
| `filesystem_arn` | Existing EFS file system ARN in the investigation region |
| `audit_bucket_arn` | Existing audit bucket ARN; verify its owner and region |
| `incident_id` | `PMOCK01` |
| `cluster_id` | `mock-cluster-run01` |
| `service_id` | `SMOCK01` |
| `token_parameter_name` | `/pd-mock-run01/token` (dedicated path under `/${name}/`) |

Confirm the active AWS identity and audit bucket before writing any resources:

```sh
aws --region "$TF_VAR_aws_region" sts get-caller-identity --query Account --output text
aws --region "$TF_VAR_investigation_region" s3api get-bucket-location \
  --bucket "${TF_VAR_audit_bucket_arn##*:}" --expected-bucket-owner "$TF_VAR_aws_account_id"
```

Create a fresh high-entropy synthetic token outside Terraform. The intake
requires a standard `SecureString` parameter (default `aws/ssm` key) containing
JSON with `access_token` and integer `expires_at` (Unix seconds). Below the token
is passed via stdin. Keep it unexported and keep tracing off. Terraform and the
mock receive only its SHA-256 digest and expiry. Intake needs more than 60
seconds left when reading the token; generate a new one if the test window slips.

```sh
set +x
mock_token=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
TF_VAR_token_sha256=$(printf '%s' "$mock_token" | sha256sum | cut -d ' ' -f 1)
TF_VAR_token_expires_at=$(($(date +%s) + 3600))
export TF_VAR_token_sha256 TF_VAR_token_expires_at

printf '%s' "$mock_token" |
  jq -Rs --arg name "$TF_VAR_token_parameter_name" \
    --argjson expires_at "$TF_VAR_token_expires_at" \
    '{Name: $name, Type: "SecureString", Value: ({access_token: ., expires_at: $expires_at} | tojson)}' |
  aws --region "$TF_VAR_aws_region" ssm put-parameter --cli-input-json file:///dev/stdin

harness=hack/pagerduty-mock
terraform -chdir="$harness" init
terraform -chdir="$harness" validate
terraform -chdir="$harness" plan -out=tfplan
```

Review the saved plan before applying it from that same root. It should deploy
only the prefixed mock, intake and investigation creator; the SSM parameter, EFS file
system and audit bucket are owned outside this state. The AWS provider creates
both public permissions for the Function URL, including `InvokeFunction`
conditioned on `InvokedViaFunctionUrl`.

## Exercise the stack

```sh
output() { terraform -chdir="$harness" output -raw "$1"; }
url=$(output mock_url)
incident=$(output incident_id)
unknown_incident=$(output unknown_incident_id)

# Expect 401 then 404. Curl reads the bearer header from stdin.
curl -sS -o /dev/null -w '%{http_code}\n' \
  "$url/incidents/$incident/alerts?limit=100&offset=0"
printf 'Authorization: Bearer %s\n' "$mock_token" |
  curl -sS -o /dev/null -w '%{http_code}\n' --header @- \
    "$url/incidents/$unknown_incident/alerts?limit=100&offset=0"
unset mock_token

bus=$(output event_bus_name)
source=$(output event_source)
service=$(output service_id)
publish_incident() {
  jq -n --arg bus "$bus" --arg source "$source" --arg service "$service" --arg id "$1" \
    --argjson count "${2:-1}" \
    '[range($count) | {EventBusName: $bus, Source: $source, DetailType: "PagerDuty Webhook",
       Detail: ({event: "incident.trigger", incident: {id: $id, service: {id: $service}}} | tojson)}]' |
    aws --region "$TF_VAR_aws_region" events put-events --entries file:///dev/stdin |
    jq -e '.FailedEntryCount == 0'
}

publish_incident "$incident" 2
publish_incident "$unknown_incident"
```

Check the intake log group (`/aws/lambda/$(output intake_function_name)`) in
`aws_region` for two successful regional investigation dispatches. The creator
serializes requests; if both arrive together, SQS may retry one. In the
investigation region, use the supplied file system ARN's `fs-…` ID to describe its access
points. Confirm exactly one access point at
`/<cluster_id>/pd-<incident_id>` and that both deliveries returned that same
access point ID. The unknown incident must have no access point. Check the
intake logs for the failed alerts lookup and the queue at `$(output dlq_url)` for
the unknown event after redrive. The harness sets intake timeout to 15 seconds
so SQS visibility is 90 seconds; redrive is asynchronous.

## Clean up

Review and apply a destroy plan against this same standalone state. Remove the
dedicated SSM parameter separately. Terraform does not manage EFS access
points created at runtime: verify the exact synthetic cluster, incident, and
access point ID recorded above, then remove only that access point in the
investigation region. This test does not mount EFS or write audit objects.
