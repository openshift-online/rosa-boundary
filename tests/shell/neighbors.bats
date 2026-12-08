#!/usr/bin/env bats

@test "neighbors resolves a hosted cluster's management and service neighbors" {
  local bin="$BATS_TEST_TMPDIR"
  cat > "$bin/ocm" <<'OCM'
#!/usr/bin/env bash
case "$*" in
  whoami) ;;
  *'--parameter page=2'*) echo '{"items":[]}' ;;
  'get /api/clusters_mgmt/v1/clusters/hosted-id/provision_shard') echo '{"id":"shard","management_cluster":"management"}' ;;
  'get /api/clusters_mgmt/v1/clusters/hosted-id') echo '{"hypershift":{"enabled":true}}' ;;
  *"search=id='external-id' or external_id='external-id'"*) echo '{"items":[{"id":"hosted-id"}]}' ;;
  *"search=cluster_id='hosted-id'"*) echo '{"items":[]}' ;;
  *"search=name='management'"*) echo '{"items":[{"cluster_management_reference":{"cluster_id":"management-id"}}]}' ;;
  'get /api/osd_fleet_mgmt/v1/service_clusters '*) echo '{"items":[{"provision_shard_reference":{"id":"shard"},"cluster_management_reference":{"cluster_id":"service-id"}}]}' ;;
  *) exit 1 ;;
esac
OCM
  chmod +x "$bin/ocm"
  run env PATH="$bin:$PATH" "$BATS_TEST_DIRNAME/../../utils/neighbors" for external-id
  [ "$status" -eq 0 ]
  [ "$output" = '{"cluster_id":"hosted-id","type":"hosted","neighbors":{"management_cluster":"management-id","service_cluster":"service-id"}}' ]
}
