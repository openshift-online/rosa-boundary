# Python Lambda observability and release checks

The five Boundary service handlers share [`boundary_observability.py`](../../lambda/common/boundary_observability.py). Each source ZIP includes the actual module at its root; the local symlinks are not deployment dependencies. Powertools comes from the AWS-published versioned layer, not the ZIP. Use the [contributor checklist](../development-standards.md#python-lambda-checklist) and [metric contracts and log queries](operations-metrics.md).

## Utility choices

| Path | Use | Keep outside Powertools |
|---|---|---|
| Human create/close | Logger, ephemeral Metrics, existing JWTVerifier. | Direct CLI and Function URL share an action contract, not an HTTP router. Keep transport parsing, issuer/audience/group checks, action-specific admission and close authorization. Do not cache launch or close results. |
| PagerDuty intake | BatchProcessor with partial failures (including all failed); SQS and EventBridge data classes. | Data classes provide access, not trust. Recheck source, service and incident, resolve the current route every delivery and retain the retry time budget. Read and verify a decrypted SecureString per use; a Parameters cache or an OAuth client here would change token handling. |
| PagerDuty create | Validation for the closed two-field request, followed by identifier, path and durable admission checks. | No generic Idempotency: a cached success could bypass a new close or changed ownership. Serialized EFS creation and collision handling remain authoritative. |
| Task reaper | Logger and Metrics for delivered lifecycle observations. | Validate the ECS route independently of the scheduled route. Missing timestamps omit duration, not event count; no deduplication. Preserve native invocation errors. |
| Investigation reaper | Logger and Metrics for close observations. | Scheduled reconciliation is not a batch of independently acknowledged records. Keep close record integrity, conditional first-failure accounting, deadline, checkpoint, copy verification and resume logic; schema validation alone proves none of them. |

Prefer allowlisting over logging payloads and masking afterwards. Do not enable event logging, response/error capture or verbose dependency diagnostics. No shared middleware, Tracer, new persistence or feature switch is required. Before adding tracing for outbound calls, qualify the backend, permissions, latency and payload suppression with the separate ADOT work (ROSAENG-77735).

The personal-dev PagerDuty mock keeps its small existing HTTP contract without a production layer. The Trusted Actions bootstrap Lambda is Go: use safe diagnostics, bounded metrics and no secret capture; its SQL retry, lock and per-invocation secret read are not Python migration targets.

## Qualify a release, per function and region

1. Match the [3.41.0 release](https://docs.aws.amazon.com/powertools/python/3.41.0/getting-started/install/) to the exact approved AWS publisher ARN, architecture, runtime and **numeric layer revision**. The version number of the Python package is not the layer revision. Intake uses Python 3.11/x86_64; the other four use Python 3.14/x86_64. Do not infer availability or content in west from a successful east deployment. Update the root, typecheck and create-investigation uv locks together. Local dev tools and validation/test extras are not copied into the ZIP.
2. Review the regional HCP plans, trigger paths, ZIP members/bytes and layer changes. In each target account/region verify `GetLayerVersionByArn`, compatible runtimes/architecture, access and code SHA. Inspect the downloaded layer against that digest, including `utilities.validation` / `fastjsonschema` for the PagerDuty creator and `utilities.auth.jwt` / crypto for human create. Confirm actual handler imports against the ZIP and layer on the managed runtime. A local import or a mock plan is not that check.
3. Run `make typecheck-lambda`, `make test-lambda`, the root unit and integration gates in [testing](../testing.md), then an approved personal-dev smoke test before PR. Verify CLI and URL auth, mixed/all-failed deliveries, close replay, native errors, one standalone EMF document per emission, expected dashboard dimensions and searchable scalar log fields. Check cold and warm invocations for correlation leakage and sensitive values without publishing raw logs.
4. Roll out one function/region at a time. Retain the prior approved ZIP **and matching layer ARN**; on import errors, query/alarm regressions or lifecycle differences revert that pair through the deployment path. Do not roll back durable records or the close pipeline. Follow the [regional cutover gates](../runbooks/create-investigation-zip-cutover.md) for human create.
