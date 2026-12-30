#!/usr/bin/env python3
import argparse
import os
import subprocess
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("format", choices=("iso", "qcow2"))
    args = parser.parse_args()
    image_key = "WORKSTATION_ISO_IMAGE" if args.format == "iso" else "WORKSTATION_IMAGE"
    try:
        image = os.environ[image_key]
        output = os.environ["OUTPUT_NAME"]
        if not image or not output:
            raise ValueError("image reference and output name must not be empty")
        options = []
        if "WORKSTATION_TARGET_IMAGE" in os.environ:
            target = os.environ["WORKSTATION_TARGET_IMAGE"]
            options = ["--bootc-target-ref", target]
        subprocess.run(
            ["python3", str(Path(__file__).with_name("ci-mount-probe.py"))],
            check=True,
        )
        env = os.environ.copy()
        env["IMAGE_BUILDER_CACHE"] = str(Path.cwd() / ".osbuild-cache")
        subprocess.run(["podman", "pull", image], check=True, env=env)
        subprocess.run(
            [
                "python3",
                "./tools/package-artifact.py",
                args.format,
                image,
                output,
                *options,
            ],
            check=True,
            env=env,
        )
        if not Path(output).is_file():
            raise ValueError(f"artifact not found: {output}")
    except (KeyError, ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f"ci-package: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
