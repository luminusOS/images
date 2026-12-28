import hashlib
import stat
import sys
from dataclasses import replace
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
LAUNCHER_SHA256 = "8f3dea01da4da2e7556683a755d414a20ee9736bb675f93e7b256ae2abcf5db4"


def check_client(content, expected):
    if not content or hashlib.sha256(content).hexdigest().encode() != expected.strip():
        raise ValueError("unexpected Workstation snap client digest")


def replace_launcher(entries, client):
    (launcher,) = [entry for entry in entries if entry.path == "/usr/bin/snap"]
    if (
        launcher.kind != "file"
        or launcher.mode != stat.S_IFREG | 0o755
        or launcher.user != "root"
        or launcher.group != "root"
        or hashlib.sha256(launcher.content).hexdigest() != LAUNCHER_SHA256
    ):
        raise ValueError("unexpected Fedora snap launcher")
    return [
        replace(entry, content=client) if entry is launcher else entry
        for entry in entries
        if not (
            entry.kind == "symlink"
            and entry.path.startswith("/usr/lib/.build-id/")
            and entry.target == "../../../../usr/bin/snap"
        )
    ]


def main():
    sys.path.insert(0, str(TOOLS))
    import producer

    class WorkstationRPM(producer.SystemRpmBackend):
        def payload(self, rpm):
            # Authenticate and check every file against the signed header before
            # replacing the launcher in the daemon package, retaining its metadata.
            entries = super().payload(rpm)
            if any(entry.path == "/" + producer.DAEMON for entry in entries):
                client = producer.read_regular(
                    TOOLS / "snap-client", producer.image.MAX_FILE_SIZE
                )
                check_client(
                    client, producer.read_regular(TOOLS / "snap-client.sha256", 65)
                )
                return replace_launcher(entries, client)
            return entries

    return producer.main(services=producer.Services(rpm=WorkstationRPM()))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as exc:
        sys.exit(f"snap client: {exc}")
