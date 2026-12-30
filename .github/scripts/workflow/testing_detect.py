import os
import re
import subprocess
import sys
from pathlib import Path

import published_base
from stable_detect import released

IMAGE_INPUTS = (
    ".dockerignore",
    ".github/workflows/containers.yml",
    ".github/scripts/workflow/build_metadata.py",
    "config",
    "editions/core",
    "editions/workstation",
    ":(exclude)editions/workstation/Containerfile.installer",
    ":(exclude)editions/workstation/Containerfile.private-kernel",
    ":(exclude)editions/workstation/private-kernel-guard.py",
    ":(exclude)editions/workstation/files/installer",
    "shared/flatpaks",
    "shared/rpm-keys",
    "shared/scripts",
    "shared/trust",
    "tools/config_values.py",
)


def should_build(fedora, live, current, built, index, *, root=published_base.ROOT):
    if not published_base.DIGEST.fullmatch(live):
        raise ValueError("invalid Fedora base digest")
    if os.environ.get("FORCE") == "true" or current != live or not built:
        return True

    tag = f"testing-{built}"
    if not published_base.release_tag("testing", fedora).fullmatch(tag):
        raise ValueError("unexpected testing version")
    if not released(tag):
        return True
    if os.environ["GITHUB_EVENT_NAME"] != "schedule":
        return False

    version, evidence, _ = published_base.release_evidence(
        os.environ["GITHUB_REPOSITORY"], "testing", fedora
    )
    workstation = evidence["images"].get("workstation")
    if (
        version != tag
        or not published_base.DIGEST.fullmatch(index)
        or not isinstance(workstation, str)
        or not workstation.endswith("@" + index)
    ):
        raise ValueError("published testing image does not match signed evidence")
    source = evidence["source"].get("commit")
    if not isinstance(source, str) or not re.fullmatch(r"[0-9a-f]{40}", source):
        raise ValueError("invalid published source commit")
    subprocess.run(
        ["git", "merge-base", "--is-ancestor", source, "HEAD"], cwd=root, check=True
    )
    result = subprocess.run(
        [
            "git",
            "diff",
            "--quiet",
            "--no-ext-diff",
            source,
            "HEAD",
            "--",
            *IMAGE_INPUTS,
        ],
        cwd=root,
        check=False,
    )
    if result.returncode != 1:
        result.check_returncode()
    print(f"Image inputs changed since {version} ({source}): {result.returncode == 1}")
    return result.returncode == 1


if __name__ == "__main__":
    build = should_build(*sys.argv[1:])
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="ascii") as output:
        print(f"build={str(build).lower()}", file=output)
