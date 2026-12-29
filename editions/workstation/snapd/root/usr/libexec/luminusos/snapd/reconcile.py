import hashlib
import json
import os
import pwd
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
RUN = Path("/run/luminusos-snapd")
STATE = Path("/var/lib/luminusos-snapd")
CACHE = Path("/var/cache/luminusos-snapd")
PUBLIC = Path("/run/extensions")
IMAGE = "luminusos-snapd.raw"
KEY = Path("/usr/share/pki/rpm-gpg/RPM-GPG-KEY-fedora-45-primary")
SYSUPDATE = "/usr/lib/systemd/systemd-sysupdate"
MIRRORS = (
    "https://fedora.c3sl.ufpr.br/linux",
    "https://mirrors.rit.edu/fedora/fedora/linux",
)
PACKAGES = {
    "snap-confine-2.77.1-0.fc45.x86_64.rpm": "38f76cc199bc99808be959086d2fd90b6feefb0e8a33a78b679b11fe6912a6d3",
    "snapd-2.77.1-0.fc45.x86_64.rpm": "df49e9d73f2cd36274298855dcdd1cec08a1704ff98d3a931ad1f33ac693f19c",
    "snapd-selinux-2.77.1-0.fc45.noarch.rpm": "ab4e9fa22dbb72f73fcd8afd683518924ae908f8019307b4eb85fb5365fa8c73",
}
POLICY = "f4da1b0a658244652cefade46225f6069b6bb0a06b738e48ed98ff5a7b989336"
POLICY_MODULE = "16d67c729c7e71015a560dbc350573c9b88fc6d18c23313a3c4561eaba95faf6"
USER_UNITS = ("snapd.session-agent.socket", "snapd.session-agent.service")
SYSTEM_UNITS = ("snapd.socket", "snapd.service", "snapd.seeded.service")
SOCKETS = (Path("/run/snapd.socket"), Path("/run/snapd-snap.socket"))
DATA = (Path("/var/lib/snapd"), Path("/var/cache/snapd"), Path("/var/snap"))
USER_WANT = Path("/run/systemd/user/sockets.target.wants/snapd.session-agent.socket")
USER_SOCKET = "/usr/lib/systemd/user/snapd.session-agent.socket"


def run(*args, timeout=120, cwd=None):
    return subprocess.run(
        args,
        check=True,
        text=True,
        stdout=subprocess.PIPE,
        timeout=timeout,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"},
    ).stdout.strip()


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def enabled():
    state = json.loads(run(SYSUPDATE, "--offline", "--json=short", "features", "snapd"))
    if (
        not isinstance(state, dict)
        or state.get("id") != "snapd"
        or type(state.get("enabled")) is not bool
    ):
        raise ValueError("invalid snapd selection")
    return state["enabled"]


def package(name, checksum):
    cached = CACHE / name
    if os.path.lexists(cached):
        if not stat.S_ISREG(cached.lstat().st_mode):
            raise ValueError(f"unsafe RPM cache entry: {name}")
        if digest(cached) == checksum:
            return cached
    with tempfile.TemporaryDirectory(dir=CACHE) as directory:
        scratch = Path(directory) / name
        for mirror in MIRRORS:
            try:
                run(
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
                    "--max-time",
                    "100",
                    "--max-filesize",
                    str(32 << 20),
                    "--output",
                    scratch,
                    f"{mirror}/releases/45/Everything/x86_64/os/Packages/s/{name}",
                )
            except subprocess.CalledProcessError:
                continue
            if digest(scratch) != checksum:
                raise ValueError(f"Fedora RPM digest mismatch: {name}")
            scratch.replace(cached)
            return cached
    raise RuntimeError(f"cannot download {name}")


def policies():
    entries = (line.split() for line in run("semodule", "-lfull").splitlines())
    return [parts for parts in entries if len(parts) >= 2 and parts[1] == "snappy"]


def owned_policy():
    marker = STATE / "policy"
    if marker.exists() and marker.read_text() != POLICY:
        raise ValueError("unrecognized saved snapd policy")
    current = policies()
    if current and (not marker.exists() or current != [["200", "snappy", "pp"]]):
        raise ValueError("an administrator already manages the snappy policy")
    if current:
        with tempfile.TemporaryDirectory(dir=RUN) as temp:
            run("semodule", "-X", "200", "-H", "-E", "snappy", cwd=temp)
            if digest(Path(temp) / "snappy.pp") != POLICY_MODULE:
                raise ValueError(
                    "the installed snappy policy is no longer managed by Workstation"
                )
    return bool(current)


def install_policy(path):
    if owned_policy():
        return
    if digest(path) != POLICY:
        raise ValueError("unexpected Fedora SELinux policy")
    (STATE / "policy").write_text(POLICY)
    run("semodule", "-X", "200", "-i", path)


def remove_policy():
    marker = STATE / "policy"
    if not marker.exists():
        return
    if owned_policy():
        run("semodule", "-X", "200", "-r", "snappy")
    paths = [p for p in DATA if p.is_dir()]
    if paths:
        run("restorecon", "-RF", *paths)
    marker.unlink()


def measure(request, labels):
    collector = (
        sys.executable,
        "-I",
        "-B",
        TOOLS / "cli.py",
        "measure",
        "--request",
        request,
        "--output",
        labels,
    )
    if not Path("/usr/.systemd-sysext/extensions").is_file():
        run(*collector)
        return

    metadata = Path("/usr/lib/extension-release.d")
    if not stat.S_ISDIR(metadata.lstat().st_mode) or os.path.lexists(
        metadata / "extension-release.luminusos-snapd"
    ):
        raise ValueError("conflicting snapd extension metadata")

    # A non-recursive bind exposes the base /usr without unmerging live extensions.
    base = request.parent / "base"
    base.mkdir()
    run(
        "unshare",
        "--mount",
        "--propagation",
        "private",
        "sh",
        "-ec",
        'mount --bind --read-only / "$1"; test -f "$1/usr/lib/os-release"; shift; exec "$@"',
        "snapd-measure",
        base,
        *collector,
        "--root",
        base,
    )


def build(work):
    rpms = [package(name, checksum) for name, checksum in PACKAGES.items()]
    producer = (sys.executable, "-I", "-B", TOOLS / "client.py")
    inputs = ("--fedora-key", KEY, *(arg for rpm in rpms for arg in ("--rpm", rpm)))
    policy = work / "snappy.pp.bz2"
    request = work / "request.json"
    labels = work / "labels.json"
    output = work / "image"
    request.write_text(
        run(*producer, "measurement-request", "--base", "/", *inputs) + "\n"
    )
    run(
        *producer,
        "export-policy",
        "--fedora-key",
        KEY,
        "--rpm",
        rpms[-1],
        "--output",
        policy,
    )
    if not enabled():
        raise RuntimeError("snapd disabled during download")
    install_policy(policy)
    measure(request, labels)
    result = json.loads(
        run(
            *producer,
            "build",
            *inputs,
            "--os-release",
            Path("/etc/os-release").resolve(),
            "--expect-request",
            request,
            "--selinux-labels",
            labels,
            "--output-dir",
            output,
        )
    )
    image = output / IMAGE
    if result["image"]["sha256"] != digest(image):
        raise ValueError("image changed during assembly")
    return image


def check_ownership():
    anchor, public = RUN / IMAGE, PUBLIC / IMAGE
    for path in (anchor, public):
        if os.path.lexists(path) and not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError(f"unexpected file at {path}")
    if public.exists() and (not anchor.exists() or not public.samefile(anchor)):
        raise ValueError("another extension occupies the snapd path")


def users():
    accounts = []
    for bus in Path("/run/user").glob("*/bus"):
        if bus.parent.name.isdecimal() and bus.is_socket():
            accounts.append(int(bus.parent.name))
    return sorted(accounts)


def user(uid, *args):
    name = pwd.getpwuid(uid).pw_name
    return run("systemctl", "--user", f"--machine={name}@.host", *args)


def session_ending(uid):
    unit = f"user@{uid}.service"
    query = ("systemctl", "show", "-p", "ActiveState", "--value", unit)
    state = run(*query)
    if state not in ("active", "deactivating"):
        return state == "inactive"
    # GDM can remove a greeter's account before logind stops its manager.
    # Unlike show-user, list-users still reports the UID during this interval.
    for account in json.loads(run("loginctl", "list-users", "--json=short")):
        if account["uid"] == uid:
            return account["state"] == "closing"
    return run(*query) == "inactive"


def mounted_snaps():
    mounts = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        path = line.split()[4]
        if path.startswith("/var/lib/snapd/snap/"):
            mounts.append(run("systemd-escape", "--path", "--suffix=mount", path))
    return mounts


def prepare_data():
    for path in DATA:
        path.mkdir(parents=True, exist_ok=True)
    for name in (
        "cache",
        "snaps",
        "snap/bin",
        "assertions",
        "dbus-1/services",
        "dbus-1/system-services",
        "seccomp/bpf",
        "desktop/applications",
        "cookie",
        "device",
        "hostfs",
        "inhibit",
        "lib/gl",
        "lib/gl32",
        "lib/glvnd",
        "lib/vulkan",
        "mount",
        "cgroup",
    ):
        (DATA[0] / name).mkdir(parents=True, exist_ok=True)
    run("systemd-tmpfiles", "--create", TOOLS / "tmpfiles.conf")
    run("restorecon", "-RF", *DATA, "/tmp/snap-private-tmp")


def start():
    prepare_data()
    if not enabled():
        raise RuntimeError("snapd disabled during activation")
    (RUN / "allowed").touch()
    USER_WANT.parent.mkdir(exist_ok=True, parents=True)
    if not os.path.lexists(USER_WANT):
        USER_WANT.symlink_to(USER_SOCKET)
        (RUN / "session-link").touch()
    run("systemctl", "start", "snapd.socket", "snapd.service")
    for uid in users():
        try:
            user(uid, "daemon-reload")
            user(uid, "start", USER_UNITS[0])
        except (KeyError, subprocess.CalledProcessError):
            if not session_ending(uid):
                raise


def require_idle(proc):
    for process in proc.iterdir():
        if not process.name.isdecimal():
            continue
        try:
            exe = os.readlink(process / "exe")
        except (FileNotFoundError, ProcessLookupError):
            continue
        if (
            exe.startswith(("/var/lib/snapd/snap/", "/snap/", "/usr/libexec/snapd/"))
            or exe == "/usr/bin/snap"
        ):
            raise RuntimeError(
                "snap process still running, close applications and retry"
            )


def stop():
    link_marker = RUN / "session-link"
    if link_marker.exists():
        if USER_WANT.is_symlink() and os.readlink(USER_WANT) == USER_SOCKET:
            USER_WANT.unlink()
        link_marker.unlink()
    run("systemctl", "stop", *SYSTEM_UNITS)
    accounts = users()
    for uid in accounts:
        user(uid, "daemon-reload")
        user(uid, "stop", *USER_UNITS)
    require_idle(Path("/proc"))
    mounts = mounted_snaps()
    if mounts:
        run("systemctl", "stop", *mounts)
    for _ in range(2):
        require_idle(Path("/proc"))
        if users() != accounts or mounted_snaps():
            raise RuntimeError("snap mounts or sessions changed during shutdown")
        if any(os.path.lexists(path) for path in SOCKETS):
            raise RuntimeError("snapd socket is still present")
        for uid in accounts:
            if os.path.lexists(f"/run/user/{uid}/snapd-session-agent.socket"):
                raise RuntimeError("session socket is still present")
            for unit in USER_UNITS:
                if (
                    user(uid, "show", "-p", "ActiveState", "--value", unit)
                    != "inactive"
                ):
                    raise RuntimeError(f"{unit} still active for {uid}")
        for unit in SYSTEM_UNITS:
            if (
                run("systemctl", "show", "-p", "ActiveState", "--value", unit)
                != "inactive"
            ):
                raise RuntimeError(f"{unit} still active")


def refresh():
    run("systemd-sysext", "refresh")
    run("systemctl", "daemon-reload")


def withdraw():
    anchor, public = RUN / IMAGE, PUBLIC / IMAGE
    was_active = (RUN / "allowed").exists()
    (RUN / "allowed").unlink(missing_ok=True)
    if anchor.exists():
        check_ownership()
        if was_active or Path("/usr/bin/snap").exists():
            stop()
        check_ownership()
        public.unlink(missing_ok=True)
        refresh()
        if Path("/usr/bin/snap").exists():
            raise RuntimeError("snapd is still merged")
        for uid in users():
            user(uid, "daemon-reload")
        anchor.unlink()
    remove_policy()


def ready():
    return Path("/usr/bin/snap").is_file() and all(path.is_socket() for path in SOCKETS)


def activate():
    check_ownership()
    if run("getenforce") != "Enforcing":
        raise RuntimeError("snapd requires SELinux enforcing")
    if (RUN / IMAGE).exists():
        if (
            (RUN / "allowed").exists()
            and (PUBLIC / IMAGE).exists()
            and owned_policy()
            and ready()
        ):
            return
        withdraw()
    if any(
        os.path.lexists(path)
        for path in (
            "/usr/bin/snap",
            "/usr/libexec/snapd",
            "/etc/extensions/" + IMAGE,
            "/var/lib/extensions/" + IMAGE,
        )
    ):
        raise ValueError("another snapd installation is present")
    PUBLIC.mkdir(exist_ok=True, parents=True)
    try:
        with tempfile.TemporaryDirectory(dir=RUN) as directory:
            image = build(Path(directory))
            image.replace(RUN / IMAGE)
        os.link(RUN / IMAGE, PUBLIC / IMAGE)
        refresh()
        for path in (
            "/usr/bin/snap",
            "/usr/libexec/snapd/snapd",
            "/usr/libexec/snapd/snap-confine",
        ):
            run("matchpathcon", "-V", path)
        start()
    except Exception:
        withdraw()
        raise


def reconcile():
    if enabled():
        activate()
        if enabled():
            return
    withdraw()


if __name__ == "__main__":
    try:
        reconcile()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        sys.exit(f"snapd: {exc}")
