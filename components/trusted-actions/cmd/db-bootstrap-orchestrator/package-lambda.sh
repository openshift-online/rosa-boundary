#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
  echo "usage: $0 PACKAGE_DIR ZIP_PATH" >&2
  exit 2
fi

SCRIPT_DIR=$(CDPATH='' cd "$(dirname "$0")" && pwd)
PACKAGE_DIR=$1
ZIP_PATH=$2
MARKER="${PACKAGE_DIR}.inputs.sha256"

mkdir -p "$(dirname "$PACKAGE_DIR")" "$(dirname "$ZIP_PATH")"

SOURCE_HASH=$(python3 - "$SCRIPT_DIR" <<'PY'
import hashlib
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
paths = (
    root / "handler.py",
    root / "requirements.txt",
    root / "package-lambda.sh",
    root / "../../internal/store/migrations/postgres/bootstrap.sql",
    root / "../../internal/store/migrations/postgres/bootstrap2.sql",
)
digest = hashlib.sha256()
for path in paths:
    digest.update(path.name.encode())
    digest.update(b"\0")
    digest.update(path.read_bytes())
print(digest.hexdigest())
PY
)

if [ ! -f "$MARKER" ] || [ "$(cat "$MARKER")" != "$SOURCE_HASH" ] ||
   [ ! -f "$PACKAGE_DIR/handler.py" ] ||
   [ ! -f "$PACKAGE_DIR/pg8000/dbapi.py" ] ||
   [ ! -f "$PACKAGE_DIR/scramp/core.py" ] ||
   [ ! -f "$PACKAGE_DIR/asn1crypto/core.py" ] ||
   [ ! -f "$PACKAGE_DIR/dateutil/parser/_parser.py" ] ||
   [ ! -f "$PACKAGE_DIR/six.py" ]; then
  TEMP_DIR=$(mktemp -d "$(dirname "$PACKAGE_DIR")/.db-bootstrap-package.XXXXXX")
  trap 'rm -rf "$TEMP_DIR"' EXIT HUP INT TERM

  mkdir -p "$TEMP_DIR/package"
  python3 -m pip install \
    --disable-pip-version-check \
    --no-compile \
    --no-deps \
    --requirement "$SCRIPT_DIR/requirements.txt" \
    --target "$TEMP_DIR/package" >&2
  cp "$SCRIPT_DIR/handler.py" "$SCRIPT_DIR/requirements.txt" \
    "$TEMP_DIR/package/"
  cp "$SCRIPT_DIR/../../internal/store/migrations/postgres/bootstrap.sql" \
    "$TEMP_DIR/package/bootstrap.sql"
  python3 - "$TEMP_DIR/package/rds-global-bundle.pem" <<'PY'
import pathlib
import ssl
import sys
import urllib.request

url = "https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem"
destination = pathlib.Path(sys.argv[1])
request = urllib.request.Request(url, headers={"User-Agent": "trusted-actions-db-bootstrap"})
with urllib.request.urlopen(request, timeout=30) as response:
    if response.status != 200:
        raise RuntimeError(f"unexpected RDS truststore response: {response.status}")
    bundle = response.read()

# Reject an invalid or empty response before it can enter the Lambda ZIP.
ssl.create_default_context(cadata=bundle.decode("ascii"))
destination.write_bytes(bundle)
PY

  cp "$SCRIPT_DIR/../../internal/store/migrations/postgres/bootstrap2.sql" \
    "$TEMP_DIR/package/bootstrap2.sql"

  rm -rf "$PACKAGE_DIR"
  mv "$TEMP_DIR/package" "$PACKAGE_DIR"
  printf '%s\n' "$SOURCE_HASH" > "$MARKER"

  trap - EXIT HUP INT TERM
  rm -rf "$TEMP_DIR"
fi

python3 - "$PACKAGE_DIR" "$ZIP_PATH" <<'PY'
import os
import pathlib
import stat
import sys
import tempfile
import zipfile

package_dir = pathlib.Path(sys.argv[1])
zip_path = pathlib.Path(sys.argv[2])
zip_path.parent.mkdir(parents=True, exist_ok=True)
fd, temporary_zip = tempfile.mkstemp(
    prefix=".db-bootstrap-orchestrator-", suffix=".zip", dir=zip_path.parent
)
os.close(fd)

try:
    with zipfile.ZipFile(
        temporary_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
    ) as archive:
        for path in sorted(package_dir.rglob("*")):
            if path.is_symlink():
                raise RuntimeError(f"symlink in Lambda package: {path}")
            if not path.is_file():
                continue
            info = zipfile.ZipInfo(
                path.relative_to(package_dir).as_posix(),
                date_time=(1980, 1, 1, 0, 0, 0),
            )
            info.create_system = 3
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(
                info, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9
            )
    os.chmod(temporary_zip, 0o644)
    os.replace(temporary_zip, zip_path)
finally:
    if os.path.exists(temporary_zip):
        os.unlink(temporary_zip)
PY
