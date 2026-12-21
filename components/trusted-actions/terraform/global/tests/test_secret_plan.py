"""Offline saved-plan regression test. Run with python3 tests/test_secret_plan.py."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class SecretPlanTest(unittest.TestCase):
    def test_global_credential_values_are_omitted(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            for name in ("secrets.tf", "variables.tf", "versions.tf", ".terraform.lock.hcl"):
                shutil.copyfile(ROOT / name, work / name)
            # Empty local state, no data sources, no HCP backend or real AWS identity.
            (work / "offline_override.tf").write_text('''provider "aws" {
  region                      = "us-east-1"
  access_key                  = "offline-example"
  secret_key                  = "offline-example"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
  skip_region_validation      = true
}
''')
            env = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR", "TF_PLUGIN_CACHE_DIR", "HTTPS_PROXY", "NO_PROXY") if k in os.environ}
            keys = ("ocm_client_secret", "ocm_token", "backplane_client_secret")
            for key in keys:
                env["TF_VAR_" + key] = "plan-canary-" + key
            env["TF_VAR_credential_revision"] = "7"

            def terraform(*args):
                return subprocess.check_output(["terraform", *args], cwd=work, env=env)

            terraform("init", "-backend=false", "-input=false", "-lockfile=readonly")
            terraform("plan", "-refresh=false", "-input=false", "-out=test.plan")
            raw = terraform("show", "-json", "test.plan")
            self.assertFalse(b"plan-canary-" in raw, "a credential input was saved in the plan")
            changes = json.loads(raw)["resource_changes"]
            version = next(r for r in changes if r["address"] == "aws_secretsmanager_secret_version.app")
            self.assertIsNone(version["change"]["after"].get("secret_string_wo"))
            self.assertEqual(version["change"]["after"]["secret_string_wo_version"], 7)


if __name__ == "__main__":
    unittest.main()
