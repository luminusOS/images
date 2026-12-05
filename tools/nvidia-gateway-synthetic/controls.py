import argparse
import re
import subprocess
import tempfile
from pathlib import Path

import dockerfile_verify
import verify


def check(binary, address, scratch, *, scenario="scratch", fixture=None):
    if scenario not in ("scratch", "dockerfile"):
        raise ValueError("invalid scenario")
    verifier = (
        dockerfile_verify.verify_image if scenario == "dockerfile" else verify.verify
    )
    with tempfile.TemporaryDirectory(dir=scratch, prefix="synthetic-controls-") as work:
        for mode in ("accept", "swap", "reject"):
            print(f"synthetic {mode} control started", flush=True)
            archive = Path(work) / f"{mode}.oci"
            command = [binary, "-addr", address, "-output", str(archive), "-mode", mode]
            if scenario == "dockerfile":
                command += [
                    "-scenario",
                    scenario,
                    "-fixture",
                    str(fixture or "dockerfile-fixture"),
                ]
            result = subprocess.run(
                command,
                text=True,
                capture_output=True,
                timeout=180,
                check=False,
            )
            if mode == "reject":
                if (
                    result.returncode == 0
                    or not result.stderr.rstrip().endswith("nonce measurement mismatch")
                    or archive.exists()
                ):
                    raise ValueError(f"reject control failed: {result.stderr}")
                continue
            hashes = re.findall(
                r"^measured sha256:([0-9a-f]{64})$", result.stderr, re.MULTILINE
            )
            if result.returncode != 0 or len(hashes) != 1 or not archive.is_file():
                raise ValueError(f"{mode} build failed: {result.stderr}")
            if mode == "accept":
                verifier(archive, hashes[0])
            else:
                try:
                    verifier(archive, hashes[0])
                except verify.NonceMismatch:
                    pass
                except ValueError as exc:
                    raise ValueError(
                        f"swap verification failed for another reason: {exc}"
                    ) from exc
                else:
                    raise ValueError("swap control unexpectedly verified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--address", required=True)
    parser.add_argument("--scratch", required=True)
    parser.add_argument(
        "--scenario", choices=("scratch", "dockerfile"), default="scratch"
    )
    parser.add_argument("--fixture")
    args = parser.parse_args()
    check(
        args.binary,
        args.address,
        args.scratch,
        scenario=args.scenario,
        fixture=args.fixture,
    )
    print("synthetic accept, swap and reject controls passed")
