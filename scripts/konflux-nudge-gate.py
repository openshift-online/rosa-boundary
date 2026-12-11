#!/usr/bin/env python3
"""Gates for a Konflux nudge PR, which bumps the pinned Trusted Actions image.

A nudge PR changes one opaque digest in the staging Terraform workspace
definitions. Every other check in this repository reads source that such a
bump does not touch, so without these nothing looks at the artifact being
deployed.

  verify-image        the digest resolves, offers linux/amd64, and was built
                      from a commit on this repository's base branch
  smoke-test          the image starts and serves its API
  provenance-report   advisory Markdown: what changed between the two images
"""

import argparse
import http.client
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

# Image repository the staging workspaces pin.
IMAGE_REPO = os.environ.get(
    "NUDGE_IMAGE_REPO", "quay.io/redhat-user-workloads/rosa-tenant/rosa-trusted-actions"
)
# Source repository the pinned image must declare in its OCI labels.
SOURCE_URL = os.environ.get("NUDGE_SOURCE_URL", "https://github.com/openshift-online/rosa-boundary")
# Terraform file holding the staging container_image pins.
TF_FILE = os.environ.get("NUDGE_TF_FILE", "hcp-terraform/rosa-trusted-actions/stage.tf")
# Source tree whose commits a pin is expected to come from.
SOURCE_PATH = os.environ.get("NUDGE_SOURCE_PATH", "components/trusted-actions")

# Konflux stamps the built revision onto the image; everything else in Labels is
# inherited from the Hummingbird base image, so only these keys are useful.
REVISION_LABELS = ("org.opencontainers.image.revision", "vcs-ref")
SOURCE_LABELS = ("org.opencontainers.image.source", "vcs-url")

DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")


def log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def err(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr, flush=True)


def require(*commands: str) -> None:
    missing = [command for command in commands if shutil.which(command) is None]
    if missing:
        sys.exit(f"ERROR: missing required command(s): {' '.join(missing)}")


def run(*argv: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True)


def git(*args: str) -> str | None:
    """Stdout of a git command, or None when it fails."""
    result = run("git", *args)
    return result.stdout if result.returncode == 0 else None


def container_images(text: str) -> list[str]:
    """Every distinct container_image value in a workspace definition.

    Matches the `key = "container_image"` line and takes the quoted value that
    follows it, so unrelated image-looking strings in the file are ignored.
    """
    images = set()
    want = False
    for line in text.splitlines():
        if re.search(r'key\s*=\s*"container_image"', line):
            want = True
        elif want and re.search(r"value\s*=", line):
            want = False
            if match := re.search(r'"([^"]+)"', line):
                images.add(match.group(1))
    return sorted(images)


def container_images_at(revision: str, file: str) -> list[str]:
    text = git("show", f"{revision}:{file}")
    if text is None:
        err(f"cannot read {file} at {revision}")
        return []
    return container_images(text)


def skopeo(ref: str, *args: str) -> dict | None:
    """Parsed `skopeo inspect` output, or None. Retries, so a flaky registry is
    not a failed gate."""
    for attempt in range(3):
        result = run("skopeo", "inspect", *args, f"docker://{ref}")
        if result.returncode == 0:
            return json.loads(result.stdout)
        if attempt < 2:
            time.sleep((attempt + 1) * 3)
    return None


def label(data: dict, keys: tuple[str, ...]) -> str:
    labels = data.get("Labels") or {}
    return next((labels[key] for key in keys if labels.get(key)), "")


def created(data: dict) -> str:
    return data.get("Created") or label(data, ("org.opencontainers.image.created",))


def short(ref: str) -> str:
    """Shorten a sha256:<64 hex> reference for display."""
    return ref.rpartition("@")[2].removeprefix("sha256:")[:12]


# --- verify-image ------------------------------------------------------------


def is_pinned_ref(ref: str) -> bool:
    """Whether a reference is a well-formed digest pin on IMAGE_REPO."""
    return ref.startswith(f"{IMAGE_REPO}@sha256:") and bool(DIGEST.match(ref.rpartition("@")[2]))


def verify_ref(ref: str, git_ref: str) -> bool:
    """Whether one pinned reference passes every check.

    Reports all problems with a reference rather than stopping at the first.
    """
    if not ref.startswith(f"{IMAGE_REPO}@sha256:"):
        err(f"{ref}: not a digest pin on {IMAGE_REPO}")
        return False
    if not DIGEST.match(ref.rpartition("@")[2]):
        err(f"{ref}: malformed digest")
        return False

    raw = skopeo(ref, "--raw")
    if raw is None:
        err(f"{ref}: manifest does not resolve in the registry")
        return False
    data = skopeo(ref)
    if data is None:
        err(f"{ref}: image configuration could not be read")
        return False

    problems = []

    # A multi-arch build publishes an index; a single-arch build publishes the
    # manifest directly. Both must end up offering linux/amd64.
    if "manifests" in raw:
        amd64 = any(
            entry.get("platform", {}).get("os") == "linux"
            and entry.get("platform", {}).get("architecture") == "amd64"
            for entry in raw["manifests"]
        )
    else:
        amd64 = data.get("Os") == "linux" and data.get("Architecture") == "amd64"
    if not amd64:
        problems.append(f"{ref}: no linux/amd64 image in the manifest")

    source = label(data, SOURCE_LABELS)
    if source != SOURCE_URL:
        problems.append(f"{ref}: source label is '{source}', expected '{SOURCE_URL}'")

    revision = label(data, REVISION_LABELS)
    if not COMMIT.match(revision):
        problems.append(f"{ref}: no usable source-revision label (got '{revision}')")
    elif git("cat-file", "-e", f"{revision}^{{commit}}") is None:
        problems.append(f"{ref}: source commit {revision} is not in this clone (needs full history)")
    elif git("merge-base", "--is-ancestor", revision, git_ref) is None:
        problems.append(f"{ref}: source commit {revision} is not reachable from {git_ref}")

    for problem in problems:
        err(problem)
    if problems:
        return False
    log(f"OK  {short(ref)}  built from {revision[:12]}  ({created(data)})")
    return True


def cmd_verify_image(args: argparse.Namespace) -> int:
    """Check that every pinned image exists and came from this repository.

    For each distinct pin, assert that the reference is a digest pin on the
    expected repository, that it resolves, that it carries a linux/amd64 image
    (what the ECS tasks run), and that it declares a source revision on this
    repository that is reachable from the base branch.

    This proves the artifact exists and came from this repository. It does not
    prove the image passed Enterprise Contract, and it does not inspect the
    deployment.
    """
    require("skopeo", "git")

    if git("rev-parse", "--verify", "--quiet", f"{args.git_ref}^{{commit}}") is None:
        err(f"cannot resolve {args.git_ref}; fetch it before running this check")
        return 2

    refs = container_images(Path(args.file).read_text())
    if not refs:
        err(f"no container_image values found in {args.file}")
        return 1

    log(f"Verifying {len(refs)} pinned image reference(s) from {args.file} against {args.git_ref}")
    if not all([verify_ref(ref, args.git_ref) for ref in refs]):
        err("pinned image verification failed")
        return 1
    log("All pinned image references verified.")
    return 0


# --- smoke-test --------------------------------------------------------------

# ROSA_TA_AUTH=disabled makes the server itself demand both ROSA_TA_KUBECONFIG
# and ROSA_TA_AWS_ENDPOINT_URL, so mock auth can never reach a real cluster or
# AWS account. Both are pointed at nothing, so the container talks to no
# external service.
SMOKE_ENV = (
    "DATABASE_URL=/tmp/rosa-ta-smoke.db",
    "ROSA_TA_AUTH=disabled",
    "ROSA_TA_KUBECONFIG=/nonexistent/smoke-test-kubeconfig",
    "ROSA_TA_AWS_ENDPOINT_URL=http://127.0.0.1:1",
)

# The server is up: check that it reports healthy, that the action catalog
# loaded, and that a database-backed read works end to end.
SMOKE_CHECKS = (
    ("/health", lambda body: body["status"] == "healthy", 'server did not report status "healthy"'),
    ("/api/v0/trusted-actions/", lambda body: len(body["items"]) > 0, "action catalog was empty"),
    (
        "/api/v0/trusted-actions/runs",
        lambda body: "items" in body,
        "run list did not return a paginated result",
    ),
)


def detect_engine() -> str:
    engine = os.environ.get("NUDGE_CONTAINER_ENGINE") or next(
        (candidate for candidate in ("podman", "docker") if shutil.which(candidate)), None
    )
    if not engine:
        sys.exit("ERROR: no container engine found; install podman or docker")
    require(engine)
    return engine


def http_get(url: str, timeout: float) -> tuple[int | None, bytes]:
    """(status, body); status is None when the request did not complete."""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()
    except (OSError, http.client.HTTPException):
        return None, b""


def check_endpoint(
    base_url: str, path: str, holds: Callable[[dict], bool], description: str
) -> bool:
    """GET a path, require HTTP 200, and require the predicate to hold."""
    status, body = http_get(base_url + path, timeout=10)
    if status != 200:
        err(f"GET {path}: expected HTTP 200, got {status or 'no response'}")
        return False
    try:
        satisfied = holds(json.loads(body))
    except (ValueError, TypeError, KeyError):
        satisfied = False
    if not satisfied:
        err(f"GET {path}: {description}; body was {body[:200].decode(errors='replace')}")
        return False
    log(f"OK  GET {path}")
    return True


def container_running(engine: str, name: str) -> bool:
    return run(engine, "inspect", "-f", "{{.State.Running}}", name).stdout.strip() == "true"


def wait_for_health(engine: str, name: str, base_url: str, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if http_get(f"{base_url}/health", timeout=3)[0] == 200:
            return True
        if not container_running(engine, name):
            err("container exited before becoming healthy")
            return False
        time.sleep(1)
    err(f"timed out after {timeout}s waiting for /health")
    return False


def exercise(engine: str, name: str, ref: str, timeout: float) -> bool:
    # An image whose entrypoint is broken exits here, before any port mapping
    # can be read, so say that rather than blaming the port.
    if not container_running(engine, name):
        err(f"{ref}: container exited immediately instead of starting the server")
        return False

    mapping = run(engine, "port", name, "8080/tcp").stdout.splitlines()
    if not mapping:
        err(f"{ref}: container published no port for 8080/tcp")
        return False
    base_url = f"http://127.0.0.1:{mapping[0].rpartition(':')[2].strip()}"

    return wait_for_health(engine, name, base_url, timeout) and all(
        check_endpoint(base_url, *check) for check in SMOKE_CHECKS
    )


def smoke_test_ref(engine: str, ref: str, timeout: float) -> bool:
    log(f"Smoke-testing {ref}")
    if run(engine, "pull", ref).returncode != 0:
        err(f"{ref}: image could not be pulled")
        return False

    name = f"rosa-ta-smoke-{secrets.token_hex(6)}"
    env = [argument for value in SMOKE_ENV for argument in ("--env", value)]

    passed = False
    try:
        started = run(engine, "run", "--detach", "--name", name, "--publish", "127.0.0.1::8080", *env, ref)
        if started.returncode != 0:
            err(f"{ref}: container failed to start: {started.stderr.strip()}")
        else:
            passed = exercise(engine, name, ref, timeout)
    finally:
        if not passed:
            logs = run(engine, "logs", name)
            log(f"--- {name} logs ---")
            for line in (logs.stdout + logs.stderr).splitlines():
                log(f"  {line}")
        run(engine, "rm", "-f", name)

    if passed:
        log(f"Smoke test passed for {ref}")
    return passed


def cmd_smoke_test(args: argparse.Namespace) -> int:
    """Start the pinned image and exercise its HTTP surface.

    Enterprise Contract checks how an image was built; it does not check that
    the binary still starts. That is exactly the failure a base-image digest
    rebuild can introduce, so this runs the image and asserts it serves real
    responses.
    """
    engine = detect_engine()

    refs = args.refs or container_images(Path(args.file).read_text())
    if not refs:
        err("no image references to test")
        return 1

    invalid = [ref for ref in refs if not is_pinned_ref(ref)]
    for ref in invalid:
        err(f"{ref}: not a digest pin on {IMAGE_REPO}")
    if invalid:
        return 1

    return 0 if all(smoke_test_ref(engine, ref, args.timeout) for ref in refs) else 1


# --- provenance-report -------------------------------------------------------

# Marker so the workflow can recognise and replace its own comment.
MARKER = "<!-- konflux-nudge-provenance -->"
MAX_LISTED_COMMITS = 50

# Paths whose presence in the source range mean merging the pin is not the
# whole change.
REVIEW_FLAGS = (
    (
        f"{SOURCE_PATH}/terraform",
        "Trusted Actions Terraform changed. This PR updates the image only — "
        "`components/trusted-actions/terraform/` is a separate root and must be applied separately.",
    ),
    (
        f"{SOURCE_PATH}/internal/store/migrations",
        "Database migrations changed. Confirm the migration is safe to run against the staging database.",
    ),
    (f"{SOURCE_PATH}/internal/auth", "Authentication code changed."),
    (f"{SOURCE_PATH}/internal/authorization", "Authorization code changed."),
    (
        f"{SOURCE_PATH}/internal/config",
        "Configuration handling changed. Check whether the workspace `app_config` or "
        "environment needs a matching update.",
    ),
    (f"{SOURCE_PATH}/openapi", "API contract changed. Check client compatibility."),
    (f"{SOURCE_PATH}/Containerfile", "Image build or runtime base changed."),
    (f"{SOURCE_PATH}/go.mod", "Dependencies changed."),
)


def resolve_pin(ref: str) -> tuple[str, str]:
    """(source commit, build timestamp) for an image, blank when unresolvable.

    An old digest that no longer resolves is a normal outcome once the registry
    has pruned it, so this never fails.
    """
    data = skopeo(ref)
    if data is None:
        return "", ""
    revision = label(data, REVISION_LABELS)
    return (revision if COMMIT.match(revision) else ""), created(data)


def pin_row(name: str, ref: str, commit: str, built: str) -> str:
    cell = f"[`{commit[:12]}`]({SOURCE_URL}/commit/{commit})" if commit else "_unresolved_"
    return f"| {name} | `{short(ref)}` | {cell} | {built} |"


def commit_lines(old_commit: str, new_commit: str) -> list[str]:
    commits = (
        git("log", "--oneline", "--no-merges", f"{old_commit}..{new_commit}", "--", SOURCE_PATH) or ""
    ).splitlines()
    if not commits:
        return [
            "No Trusted Actions source changes between these images — rebuild only "
            "(base image, pipeline, or dependency refresh).",
            "",
        ]

    lines = [
        f"**{len(commits)} Trusted Actions commit(s)** in `{old_commit[:12]}..{new_commit[:12]}`:",
        "",
        "```",
        *commits[:MAX_LISTED_COMMITS],
        "```",
        "",
    ]
    if len(commits) > MAX_LISTED_COMMITS:
        lines += [f"_Showing the first {MAX_LISTED_COMMITS} of {len(commits)} commits._", ""]
    return lines


def flag_lines(old_commit: str, new_commit: str) -> list[str]:
    changed = (git("diff", "--name-only", old_commit, new_commit, "--", SOURCE_PATH) or "").splitlines()
    notes = [note for path, note in REVIEW_FLAGS if any(name.startswith(path) for name in changed)]
    if not notes:
        return []
    return ["#### Review flags", "", *[f"- {note}" for note in notes], ""]


def report(base: str, head: str, file: str) -> list[str]:
    old_refs = container_images_at(base, file)
    new_refs = container_images_at(head, file)
    lines = [MARKER, "### Trusted Actions image pin", ""]

    if old_refs == new_refs:
        return lines + ["No change to the pinned Trusted Actions image."]

    if len(old_refs) != 1 or len(new_refs) != 1:
        return lines + [
            f"This PR leaves {len(new_refs)} distinct pinned image(s) where there was "
            f"{len(old_refs)}. Listing them without a commit range:",
            "",
            *[f"- current: `{ref}`" for ref in old_refs or ["none"]],
            *[f"- proposed: `{ref}`" for ref in new_refs or ["none"]],
        ]

    old_commit, old_built = resolve_pin(old_refs[0])
    new_commit, new_built = resolve_pin(new_refs[0])
    lines += [
        "|  | digest | source commit | built |",
        "| --- | --- | --- | --- |",
        pin_row("current", old_refs[0], old_commit, old_built),
        pin_row("proposed", new_refs[0], new_commit, new_built),
        "",
    ]

    if not old_commit or not new_commit:
        return lines + [
            "Cannot show a commit range: at least one image did not resolve to a source commit."
        ]
    if any(git("cat-file", "-e", f"{commit}^{{commit}}") is None for commit in (old_commit, new_commit)):
        return lines + ["Cannot show a commit range: a source commit is missing from this clone."]
    if git("merge-base", "--is-ancestor", old_commit, new_commit) is None:
        return lines + [
            "Cannot show a commit range: the proposed image is not built from a descendant of "
            "the current one. Check whether this pin moves backwards."
        ]

    return lines + commit_lines(old_commit, new_commit) + flag_lines(old_commit, new_commit)


def cmd_provenance_report(args: argparse.Namespace) -> int:
    """Report what a nudge PR actually changes.

    A nudge PR shows two opaque digests. This resolves both back to their source
    commits through the image's OCI labels, lists the Trusted Actions commits
    between them, and flags changes that an image pin alone does not deploy.

    Advisory only: it never fails on content, exiting non-zero only when it
    cannot run at all.
    """
    require("skopeo", "git")

    text = "\n".join(report(args.base, args.head, args.file)) + "\n"
    if args.output:
        Path(args.output).write_text(text)
        log(f"Wrote provenance report to {args.output}")
    else:
        sys.stdout.write(text)
    return 0


# --- entry point -------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    commands = parser.add_subparsers(required=True)

    def add(
        name: str, handler: Callable[[argparse.Namespace], int]
    ) -> argparse.ArgumentParser:
        doc = handler.__doc__ or ""
        sub = commands.add_parser(
            name,
            help=doc.partition("\n")[0],
            description=doc,
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        sub.add_argument(
            "--file", default=TF_FILE, help="Terraform file holding the container_image pins"
        )
        sub.set_defaults(handler=handler)
        return sub

    verify = add("verify-image", cmd_verify_image)
    verify.add_argument(
        "--git-ref",
        default=os.environ.get("NUDGE_GIT_REF", "origin/main"),
        help="branch the image's source commit must be reachable from",
    )

    smoke = add("smoke-test", cmd_smoke_test)
    smoke.add_argument("refs", nargs="*", help="image(s) to test; defaults to the pins in --file")
    smoke.add_argument(
        "--timeout", type=int, default=90, help="how long to wait for /health, in seconds"
    )

    provenance = add("provenance-report", cmd_provenance_report)
    provenance.add_argument("--base", required=True, help="revision the PR merges into")
    provenance.add_argument("--head", required=True, help="revision the PR proposes")
    provenance.add_argument("--output", help="write the report here instead of stdout")

    args = parser.parse_args()
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
