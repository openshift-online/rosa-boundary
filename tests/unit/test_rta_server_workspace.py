"""Every managed Boundary Region must receive the shared TA origin."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / "hcp-terraform/rosa-boundary/main.tf").read_text()
TA_SOURCE = (ROOT / "hcp-terraform/rosa-trusted-actions/stage.tf").read_text()
# terraform fmt keeps workspace declarations/closing braces at four spaces.
WORKSPACE_BLOCK = re.compile(r"^    ([\w-]+) = \{\n(.*?)^    \}", re.M | re.S)
WORKSPACES = dict(WORKSPACE_BLOCK.findall(SOURCE))
REGIONAL = {
    name: body for name, body in WORKSPACES.items()
    if re.search(r'working_directory\s*=\s*"deploy/regional"', body)
}


def test_all_regions_use_the_shared_origin():
    assert {
        "rosa-boundary-stage-regional",
        "rosa-boundary-stage-regional-us-west-2",
        "rosa-boundary-prod-regional-us-east-1",
        "rosa-boundary-prod-regional-us-west-2",
    } <= REGIONAL.keys()
    for name, body in REGIONAL.items():
        assert len(re.findall(r'key\s*=\s*"rta_server_url"', body)) == 1, name
        assert re.search(
            r'key\s*=\s*"rta_server_url"\s+value\s*=\s*local\.rta_server_url\b',
            body,
        ), name


def test_shared_origin_matches_the_declared_ta_staging_hostname():
    origin = re.search(r'rta_server_url\s*=\s*"([^"]+)"', SOURCE)
    assert origin
    ta_workspaces = dict(WORKSPACE_BLOCK.findall(TA_SOURCE))
    # Global staging requests the certificate used by both staging regions.
    for name in ("rosa-trusted-actions-global", "rosa-trusted-actions-stage", "rosa-trusted-actions-stage-us-west-2"):
        hostnames = re.findall(
            r'key\s*=\s*"internal_fqdn"\s+value\s*=\s*"([^"]+)"', ta_workspaces[name]
        )
        assert [origin[1]] == ["https://" + hostname for hostname in hostnames], name


def test_no_credential_or_timeout_overrides_are_added():
    for name, body in REGIONAL.items():
        assert not re.search(r'key\s*=\s*"(?:OCM_CONFIG|OCM_KEYRING|RTA_TIMEOUT)"', body), name
