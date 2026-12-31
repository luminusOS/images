#!/usr/bin/env python3
import argparse
import os
import shlex
import subprocess
import sys
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("format", choices=("iso", "qcow2"))
    parser.add_argument("image")
    parser.add_argument("output")
    parser.add_argument("pointer", nargs="?")
    parser.add_argument("--output-dir", type=Path, default=Path("."))
    parser.add_argument("--blueprint", type=Path)
    parser.add_argument("--bootc-target-ref")
    args = parser.parse_args()
    if not args.image or not args.output:
        parser.error("image and output must not be empty")
    if args.format != "qcow2" and (args.bootc_target_ref or args.blueprint):
        parser.error("only disk builds accept an update target or a user blueprint")
    if args.bootc_target_ref is not None and not args.bootc_target_ref.strip():
        parser.error("empty update target")
    command = ([] if os.geteuid() == 0 else ["sudo"]) + [
        "image-builder",
        "build",
        "--output-dir",
        str(args.output_dir),
        "--output-name",
        args.output,
    ]
    if cache := os.environ.get("IMAGE_BUILDER_CACHE"):
        command.extend(["--cache", cache])
    if args.bootc_target_ref:
        command.extend(["--bootc-target-ref", args.bootc_target_ref])
    if args.blueprint:
        command.extend(["--blueprint", str(args.blueprint)])
    command.extend(
        [
            "--bootc-ref",
            args.image,
            "generic-iso" if args.format == "iso" else "qcow2",
        ]
    )
    if os.environ.get("IMAGE_BUILDER_DRY_RUN", "0") == "1":
        print(shlex.join(command))
        return 0
    try:
        subprocess.run(command, check=True)
        path = Path.cwd() / args.output_dir / args.output
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Expected artifact was not created: {path}")
        if args.pointer:
            Path(args.pointer).write_text(f"{path}\n")
            print(f"Wrote artifact pointer: {args.pointer} -> {path}")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"package-artifact: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
