import hashlib
import subprocess
from pathlib import Path

COMMIT = "b1c7f2de67693085e8dc4a5249a43271a8338d0d"
REPO = f"https://raw.githubusercontent.com/luminusOS/system-extensions/{COMMIT}"
SOURCES = {
    "extensions/snapd/producer.py": "8cfd1fa620d70994b032f095d143319a774c6a149d02b453e3872ce92b6380ad",
    "extensions/snapd/image.py": "1fd8fc4ec9d9534041930656948ba401701d2146187a02d2ea975ff1c1d0db95",
    "extensions/snapd/release.py": "d0310fdddc16cdcbb72e3661be95df585721a2044f69a98fec2e0356c45c54f7",
    "tests/snapd/collector/cli.py": "1db5c25a23c1030a5d8320af58acd229b723b6f1e0d7c9a948ac9b6257d3b5f1",
    "tests/snapd/collector/measure.py": "8d41758a1cc4454d45235ab3fc4a224e93d2946117757bf911447bc3ee30496b",
}


def download(url):
    return subprocess.run(
        [
            "curl",
            "--disable",
            "--fail",
            "--silent",
            "--show-error",
            "--proto",
            "=https",
            "--max-filesize",
            "1048576",
            "--max-time",
            "60",
            "--retry",
            "2",
            url,
        ],
        check=True,
        stdout=subprocess.PIPE,
    ).stdout


def fetch(name, digest, output):
    data = download(f"{REPO}/{name}")
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"unexpected source digest for {name}")
    output.write_bytes(data)


def install(root):
    target = root / "usr/libexec/luminusos/snapd"
    for name, digest in SOURCES.items():
        fetch(name, digest, target / Path(name).name)


if __name__ == "__main__":
    install(Path("/"))
