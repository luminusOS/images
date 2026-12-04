import errno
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
    except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
        raise CleanupError("Docker operation failed") from exc
    return result.stdout


def clean(root, name):
    if not root.exists():
        return
    if root.is_symlink() or not root.is_dir():
        raise CleanupError("workspace_identity")
    try:
        owner = (root / "owner").read_text()
    except (OSError, UnicodeError) as exc:
        raise CleanupError("workspace_identity") from exc
    if owner != name:
        raise CleanupError("workspace_identity")
    if (root / "active").exists():
        for kind, listing in (
            ("container", ("container", "ls", "-a", "--format", "{{.Names}}")),
            ("volume", ("volume", "ls", "-q")),
        ):
            try:
                names = docker(*listing).splitlines()
            except CleanupError as exc:
                raise CleanupError(f"{kind}_list") from exc
            if name not in names:
                continue
            try:
                label = docker(
                    kind,
                    "inspect",
                    "--format",
                    '{{index .Config.Labels "io.luminus.synthetic.owner"}}'
                    if kind == "container"
                    else '{{index .Labels "io.luminus.synthetic.owner"}}',
                    name,
                ).strip()
            except CleanupError as exc:
                raise CleanupError(f"{kind}_inspect") from exc
            if label != name:
                raise CleanupError(f"{kind}_label")
            try:
                if kind == "container":
                    docker("container", "rm", "-f", name)
                else:
                    docker("volume", "rm", name)
            except CleanupError as exc:
                raise CleanupError(f"{kind}_remove") from exc
            try:
                names = docker(*listing).splitlines()
            except CleanupError as exc:
                raise CleanupError(f"{kind}_confirm") from exc
            if name in names:
                raise CleanupError(f"{kind}_confirm")
    try:
        shutil.rmtree(root)
    except OSError as exc:
        raise CleanupError("workspace_remove") from exc


def main():
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    runner_temp = os.environ.get("RUNNER_TEMP", "")
    if (
        not re.fullmatch(r"[0-9]+", run_id)
        or not re.fullmatch(r"[0-9]+", attempt)
        or not runner_temp
    ):
        raise CleanupError("runner_identity")
    name = f"gateway-{run_id}-{attempt}"
    clean(Path(runner_temp) / f"gateway-synthetic-{run_id}-{attempt}", name)


def report_error(exc):
    codes = {
        "runner_identity",
        "workspace_identity",
        "workspace_remove",
        *(
            f"{kind}_{stage}"
            for kind in ("container", "volume")
            for stage in ("list", "inspect", "label", "remove", "confirm")
        ),
    }
    code = str(exc) if str(exc) in codes else "unknown"
    detail = ""
    if code == "workspace_remove" and isinstance(exc.__cause__, OSError):
        number = exc.__cause__.errno
        known = {
            errno.EACCES: "EACCES",
            errno.EPERM: "EPERM",
            errno.ENOTEMPTY: "ENOTEMPTY",
            errno.EBUSY: "EBUSY",
            errno.EROFS: "EROFS",
            errno.ENOENT: "ENOENT",
            errno.EIO: "EIO",
            errno.ELOOP: "ELOOP",
            errno.ENOSPC: "ENOSPC",
            errno.ESTALE: "ESTALE",
        }
        reason = known.get(number, "other") if type(number) is int else "other"
        detail = f" (errno={reason})"
    print(f"Synthetic cleanup failed: {code}{detail}.", file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except CleanupError as exc:
        report_error(exc)
        sys.exit(1)
    print("Synthetic cleanup completed or no workspace was created.")
