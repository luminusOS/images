import json
import os
import subprocess
import sys
from pathlib import Path

VERSION = "7.3.6-300.fc45.x86_64"
NAMES = {
    "kernel",
    "kernel-core",
    "kernel-modules",
    "kernel-modules-core",
    "kernel-modules-extra",
}


def system_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("PYTHONHOME", None)
    env.pop("LD_LIBRARY_PATH", None)
    return env


def kernel_packages() -> list[str]:
    result = subprocess.run(
        ["rpm", "-qa", "--qf", "%{NAME}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}|%{ARCH}\n"],
        check=True,
        capture_output=True,
        text=True,
        env=system_env(),
    )
    return [
        line
        for line in result.stdout.splitlines()
        if line.split("|", 1)[0] == "kernel"
        or line.split("|", 1)[0].startswith("kernel-")
    ]


def validate_packages(rows: list[str], *, bootstrap: bool = False) -> None:
    expected = {f"{name}|0|7.3.6|300.fc45|x86_64" for name in NAMES}
    four = expected - {"kernel-modules-extra|0|7.3.6|300.fc45|x86_64"}
    if len(rows) != len(set(rows)) or not (
        set(rows) == expected or (bootstrap and set(rows) == four)
    ):
        raise ValueError(f"kernel RPM identity mismatch: {rows!r}")


def check_packages() -> None:
    validate_packages(kernel_packages())


def transaction(command: list[str]) -> None:
    selection()
    subprocess.run(command, check=True, env=system_env())
    selection()


def bootstrap(command: list[str]) -> None:
    rows = kernel_packages()
    if rows:
        validate_packages(rows, bootstrap=True)
        validate_selection(*selection_state())
    else:
        output, modules = selection_state()
        if json.loads(output) != [] or modules:
            raise ValueError("bootstrap requires empty kernel selection and modules")
    subprocess.run(command, check=True, env=system_env())
    selection()


def validate_selection(output: str, modules: list[str]) -> None:
    entries = json.loads(output)
    if (
        not isinstance(entries, list)
        or len(entries) != 1
        or not isinstance(entries[0], dict)
        or entries[0].get("version") != VERSION
        or entries[0].get("has_kernel") is not True
        or modules != [VERSION]
    ):
        raise ValueError("kernel selection is not uniquely pinned")


def selection_state() -> tuple[str, list[str]]:
    result = subprocess.run(
        ["kernel-install", "list", "--json", "pretty"],
        check=True,
        capture_output=True,
        text=True,
        env=system_env(),
    )
    try:
        modules = sorted(path.name for path in Path("/lib/modules").iterdir())
    except FileNotFoundError:
        modules = []
    return result.stdout, modules


def selection() -> None:
    check_packages()
    validate_selection(*selection_state())


def main() -> None:
    if sys.argv[1:] == ["selection"]:
        selection()
    elif len(sys.argv) > 2 and sys.argv[1] == "bootstrap":
        bootstrap(sys.argv[2:])
    elif len(sys.argv) > 2 and sys.argv[1] == "transaction":
        transaction(sys.argv[2:])
    else:
        raise SystemExit(
            "expected selection, bootstrap COMMAND..., or transaction COMMAND..."
        )


if __name__ == "__main__":
    main()
