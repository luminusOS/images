import hashlib
import os
import subprocess
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERSION = "2.77.1"
URL = f"https://github.com/canonical/snapd/releases/download/{VERSION}/snapd_{VERSION}.no-vendor.tar.xz"
SOURCE_SHA256 = "edff50a59f69702639fe142301bbb711797610b4083cd944d9cc4e282d996cf5"


def extract(archive, work):
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != SOURCE_SHA256:
            raise ValueError("unexpected snapd source digest")
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r:xz") as tar:
            tar.extractall(work, filter="data")
    return work / f"snapd-{VERSION}"


def build(archive, output):
    with tempfile.TemporaryDirectory() as directory:
        source = extract(archive, Path(directory))
        subprocess.run(
            [
                "git",
                "apply",
                "--whitespace=error",
                HERE / "var-home.patch",
                HERE / "client-dependencies.patch",
            ],
            cwd=source,
            check=True,
        )
        env = {
            **os.environ,
            "GOENV": "off",
            "GOWORK": "off",
            "GOCACHE": f"{directory}/cache",
            "GOMODCACHE": f"{directory}/modules",
            "GOTOOLCHAIN": "local",
            "GOPROXY": "https://proxy.golang.org",
            "GOSUMDB": "sum.golang.org",
            "GOPRIVATE": "",
            "GONOPROXY": "",
            "GONOSUMDB": "",
            "GOFLAGS": "-modcacherw",
        }
        locked = {
            path: path.read_bytes() for path in (source / "go.mod", source / "go.sum")
        }
        subprocess.run(["go", "mod", "vendor"], cwd=source, env=env, check=True)
        if any(path.read_bytes() != data for path, data in locked.items()):
            raise ValueError("snapd module versions or checksums changed")
        env["GOPROXY"] = "off"
        env["GOFLAGS"] = "-mod=vendor -trimpath -buildvcs=false"
        subprocess.run(
            [
                "go",
                "test",
                "-count=1",
                "./snap/snapenv",
                "./asserts",
                "./asserts/assertstest",
            ],
            cwd=source,
            env=env,
            check=True,
        )
        client = output / "snap-client"
        subprocess.run(
            [
                "go",
                "build",
                "-buildmode=pie",
                "-ldflags",
                f"-s -w -X github.com/snapcore/snapd/snapdtool.Version={VERSION}-luminusos",
                "-o",
                client,
                HERE / "main.go",
            ],
            cwd=source,
            env=env,
            check=True,
        )
        client.chmod(0o644)
        with client.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        (output / "snap-client.sha256").write_text(digest + "\n")


def main():
    with tempfile.TemporaryDirectory() as directory:
        archive = Path(directory) / "snapd.tar.xz"
        subprocess.run(
            [
                "curl",
                "--disable",
                "--fail",
                "--silent",
                "--show-error",
                "--location",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--max-filesize",
                "33554432",
                "--max-time",
                "120",
                "--retry",
                "2",
                "--output",
                archive,
                URL,
            ],
            check=True,
        )
        build(archive, Path("/client"))


if __name__ == "__main__":
    main()
