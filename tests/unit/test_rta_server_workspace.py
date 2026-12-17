"""Every managed Boundary Region must receive its environment's TA origin."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / "hcp-terraform/rosa-boundary/main.tf").read_text()
TA_MAIN = (ROOT / "hcp-terraform/rosa-trusted-actions/main.tf").read_text()
TA_SOURCE = (
    (ROOT / "hcp-terraform/rosa-trusted-actions/stage.tf").read_text()
    + (ROOT / "hcp-terraform/rosa-trusted-actions/prod.tf").read_text()
)
# terraform fmt keeps workspace declarations/closing braces at four spaces.
WORKSPACE_BLOCK = re.compile(r"^    ([\w-]+) = \{\n(.*?)^    \}", re.M | re.S)
WORKSPACES = dict(WORKSPACE_BLOCK.findall(SOURCE))
REGIONAL = {
    name: body for name, body in WORKSPACES.items()
    if re.search(r'working_directory\s*=\s*"deploy/regional"', body)
}
TA_WORKSPACES = dict(WORKSPACE_BLOCK.findall(TA_SOURCE))

LOCAL_ORIGINS = re.search(r"^  rta_server_url = \{\n(.*?)^  \}", SOURCE, re.M | re.S)
assert LOCAL_ORIGINS, "local.rta_server_url map not found"
ORIGINS = dict(re.findall(
    r'^\s+(stage|prod)\s*=\s*"([^"]+)"\s*$', LOCAL_ORIGINS.group(1), re.M
))


def test_every_region_uses_its_environment_origin():
    assert {
        "rosa-boundary-stage-regional",
        "rosa-boundary-stage-regional-us-west-2",
        "rosa-boundary-prod-regional-us-east-1",
        "rosa-boundary-prod-regional-us-west-2",
    } <= REGIONAL.keys()
    for name, body in REGIONAL.items():
        environment = re.search(r'rosa-boundary-(stage|prod)-regional', name).group(1)
        assert len(re.findall(r'key\s*=\s*"rta_server_url"', body)) == 1, name
        assert re.search(
            rf'key\s*=\s*"rta_server_url"\s+value\s*=\s*local\.rta_server_url\.{environment}\b',
            body,
        ), name


def test_each_origin_matches_the_declared_ta_hostname():
    assert {"stage", "prod"} <= set(ORIGINS)
    ta_origins = {}
    for name, body in TA_WORKSPACES.items():
        environment = re.search(r'key\s*=\s*"environment"\s+value\s*=\s*"(stage|prod)"', body)
        hostname = re.search(r'key\s*=\s*"internal_fqdn"\s+value\s*=\s*"([^"]+)"', body)
        if not (environment and hostname):
            continue
        ta_origins.setdefault(environment.group(1), set()).add(hostname.group(1))
    assert {"stage", "prod"} <= set(ta_origins)
    for environment, hostnames in ta_origins.items():
        assert len(hostnames) == 1, (environment, hostnames)
        assert ORIGINS[environment] == "https://" + next(iter(hostnames)), environment


def test_module_is_wired_to_both_stage_and_prod_workspaces():
    merge_call = re.search(r"workspaces\s*=\s*merge\(([^)]*)\)", TA_MAIN)
    assert merge_call, "workspaces = merge(...) not found in rosa-trusted-actions/main.tf"
    args = merge_call.group(1)
    assert "local.stage_workspaces" in args, args
    assert "local.prod_workspaces" in args, args


def test_no_credential_or_timeout_overrides_are_added():
    for name, body in REGIONAL.items():
        assert not re.search(r'key\s*=\s*"(?:OCM_CONFIG|OCM_KEYRING|RTA_TIMEOUT)"', body), name
