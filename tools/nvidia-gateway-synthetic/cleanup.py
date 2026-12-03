import os
import re
import shutil
import subprocess
import sys
from pathlib import Path


class CleanupError(Exception):
    pass


def docker(*args):
    try:
        result = subprocess.run(
            ["docker", *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=45,
            check=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise CleanupError("Docker operation failed") from exc
    return result.stdout


def clean(root, name):
    if not root.exists():
        return
    if root.is_symlink() or not root.is_dir():
        raise CleanupError("invalid workspace")
    try:
        owner = (root / "owner").read_text()
    except OSError as exc:
        raise CleanupError("missing workspace identity") from exc
    if owner != name:
        raise CleanupError("workspace identity mismatch")
    if (root / "active").exists():
        for kind, listing in (
            ("container", ("container", "ls", "-a", "--format", "{{.Names}}")),
            ("volume", ("volume", "ls", "-q")),
        ):
            if name not in docker(*listing).splitlines():
                continue
            label = docker(
                kind,
                "inspect",
                "--format",
                '{{index .Config.Labels "io.luminus.synthetic.owner"}}'
                if kind == "container"
                else '{{index .Labels "io.luminus.synthetic.owner"}}',
                name,
            ).strip()
            if label != name:
                raise CleanupError("resource identity mismatch")
            if kind == "container":
                docker("container", "rm", "-f", name)
            else:
                docker("volume", "rm", name)
            if name in docker(*listing).splitlines():
                raise CleanupError("resource remains")
    try:
        shutil.rmtree(root)
    except OSError as exc:
        raise CleanupError("workspace removal failed") from exc


def main():
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    runner_temp = os.environ.get("RUNNER_TEMP", "")
    if (
        not re.fullmatch(r"[0-9]+", run_id)
        or not re.fullmatch(r"[0-9]+", attempt)
        or not runner_temp
    ):
        raise CleanupError("invalid runner identity")
    name = f"gateway-{run_id}-{attempt}"
    clean(Path(runner_temp) / f"gateway-synthetic-{run_id}-{attempt}", name)


if __name__ == "__main__":
    try:
        main()
    except CleanupError:
        print(
            "Synthetic cleanup failed; resource ownership or removal could not be confirmed.",
            file=sys.stderr,
        )
        sys.exit(1)
    print("Synthetic cleanup completed or no workspace was created.")
