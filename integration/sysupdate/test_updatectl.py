"""Drive Fedora's updatectl and sysupdated over a private bus with local files."""

import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class UpdatectlTests(unittest.TestCase):
    def run_isolated(self, test, *, driver=True):
        setup = r"""
set -eu
mkdir -p /etc/sysupdate.d /run/systemd/system /var/lib /run/dbus
mkdir -p /usr/lib/sysupdate.d /usr/lib/luminusos /usr/libexec/luminusos
printf 'root:x:0:0:root:/root:/bin/bash\n' > /etc/passwd
printf 'root:x:0:\n' > /etc/group
systemd-id128 new > /etc/machine-id
ln -s ../usr/lib/os-release /etc/os-release
w=/source/editions/workstation
s="$w/files/system/usr"
cp -a "$s/lib/luminusos/sysupdate-discovery" /usr/lib/luminusos/
if [ "$1" = yes ]; then
    cp "$w"/snapd/root/usr/lib/sysupdate.d/snapd.feature /usr/lib/sysupdate.d/
    cp "$s"/share/luminusos/nvidia-sysupdate/*.{feature,transfer} /usr/lib/sysupdate.d/
    mkdir /tmp/nvidia
    sed -i 's/^Type=url-file/Type=regular-file/;s|^Path=https:.*|Path=/tmp/nvidia/|' /usr/lib/sysupdate.d/*.transfer
fi
bash "$w/sysext/feature-manifest.sh" generate "$w/features" /
cp "$s"/libexec/luminusos/{sysext,sysupdate-host} /usr/libexec/luminusos/
export SYSTEMD_SYSUPDATE_PATH="$(sed -n 's/^Environment=SYSTEMD_SYSUPDATE_PATH=//p' "$s/lib/systemd/system/systemd-sysupdated.service.d/60-luminusos-features.conf")"
test -x "$SYSTEMD_SYSUPDATE_PATH"
printf '%s\n' '#!/bin/sh' 'echo "$@" >>/tmp/services' 'test ! -f /tmp/fail' > /tmp/systemctl
chmod +x /tmp/systemctl
export PATH=/tmp:/usr/bin:/usr/sbin
exec dbus-run-session -- bash -ec "$2"
"""
        daemon = r"""
export DBUS_SYSTEM_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS"
/usr/lib/systemd/systemd-sysupdated &
daemon=$!
trap 'kill "$daemon" || :; wait "$daemon" || :' EXIT
for i in {1..80}; do
    if busctl --no-pager --no-legend list --acquired | grep -q org.freedesktop.sysupdate1; then break; fi
    sleep .05
done
sysupdate=/usr/lib/systemd/systemd-sysupdate
"""
        mounts = []
        for path in (
            "/usr/bin",
            "/usr/lib64",
            "/usr/lib/systemd",
            "/usr/lib/os-release",
            "/usr/share/dbus-1",
        ):
            mounts.extend(["--ro-bind", path, path])
        command = [
            "bwrap",
            "--unshare-all",
            "--die-with-parent",
            "--uid",
            "0",
            "--gid",
            "0",
            *mounts,
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/bin",
            "/bin",
            "--ro-bind",
            str(ROOT),
            "/source",
            "--ro-bind",
            str(
                ROOT
                / "editions/workstation/files/system/usr/share/luminusos/nvidia-sysupdate"
            ),
            "/usr/share/luminusos/nvidia-sysupdate",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
            "--dir",
            "/run",
            "--dir",
            "/var",
            "--clearenv",
            "--setenv",
            "HOME",
            "/tmp",
            "--setenv",
            "PATH",
            "/usr/bin:/usr/sbin",
            "--setenv",
            "LC_ALL",
            "C",
            "--chdir",
            "/tmp",
            "bash",
            "-ec",
            setup,
            "bash",
            "yes" if driver else "no",
            daemon + test,
        ]
        result = subprocess.run(
            command, check=False, capture_output=True, text=True, timeout=40
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_snapd_now_without_nvidia_waits_for_service_and_reports_failure(self):
        self.run_isolated(r"""
updatectl enable snapd --now
grep -Fx 'start luminusos-snapd.service' /tmp/services
$sysupdate --offline --json=short features snapd | jq -e '.enabled'
$sysupdate --offline --json=short features nvidia-driver | jq -e '.enabled == false'
test ! -e /var/lib/luminusos/nvidia
: > /tmp/services
updatectl disable --now snapd
grep -Fx 'start luminusos-snapd.service' /tmp/services
$sysupdate --offline --json=short features snapd | jq -e '.enabled == false'
touch /tmp/fail
if updatectl enable --now snapd; then exit 1; fi
if updatectl disable snapd --now; then exit 1; fi
""")

    def test_pin_does_not_enable_the_driver_or_block_snapd(self):
        self.run_isolated(r"""
for t in /usr/lib/sysupdate.d/5*.transfer; do
    d=/run/sysupdate.d/${t##*/}.d
    mkdir -p "$d"
    printf '[Transfer]\nProtectVersion=620.70.06-1\n' > "$d/50-luminusos-pin.conf"
done
updatectl enable snapd --now
grep -Fx 'start luminusos-snapd.service' /tmp/services
$sysupdate --offline --json=short features nvidia-driver | jq -e '.enabled == false'
""")

    def test_generic_features_are_discoverable_without_a_driver(self):
        for driver in (False, True):
            with self.subTest(driver=driver):
                self.run_isolated(
                    r"""
updatectl features dummy
updatectl enable dummy --now
grep -Fx 'start luminusos-sysext-sync.service' /tmp/services
$sysupdate --offline --json=short features dummy | jq -e '.enabled'
updatectl disable dummy --now
$sysupdate --offline --json=short features dummy | jq -e '.enabled == false'
""",
                    driver=driver,
                )

    def test_administrator_transfer_is_visible_with_nvidia_disabled(self):
        for driver in (False, True):
            with self.subTest(driver=driver):
                self.run_isolated(
                    r"""
mkdir -p /tmp/installed /tmp/source
touch /tmp/installed/local_13 /tmp/source/local_14
cat > /etc/sysupdate.d/local.transfer <<EOF
[Source]
Type=regular-file
Path=/tmp/source/
MatchPattern=local_@v

[Target]
Type=regular-file
Path=/tmp/installed/
MatchPattern=local_@v
EOF
"$SYSTEMD_SYSUPDATE_PATH" --json=short list | jq -e '.all == ["14","13"]'
test ! -e /tmp/services
""",
                    driver=driver,
                )

    def test_driver_revisions_remain_independent_of_snapd(self):
        self.run_isolated(r"""
store=/var/lib/luminusos/nvidia/sysupdate/$(uname -r)
mkdir -p "$store/rev_620.70.06-1" /tmp/nvidia/rev_{620.70.06-1,625.12.34-2}
for transfer in /usr/lib/sysupdate.d/*.transfer; do
    name=$(sed -n 's|^MatchPattern=rev_@v/||p' "$transfer" | head -1)
    touch "$store/rev_620.70.06-1/$name" /tmp/nvidia/rev_{620.70.06-1,625.12.34-2}/"$name"
done
updatectl enable nvidia-driver --now
updatectl enable --now snapd
$sysupdate --offline --json=short features nvidia-driver |
    jq -e '.enabled and (.transfers | length == 7)'
$sysupdate --json=short list | jq -e '.all == ["625.12.34-2","620.70.06-1"]'
updatectl disable snapd --now
$sysupdate --offline --json=short features nvidia-driver | jq -e '.enabled'
test "$(find "$store" -type f | wc -l)" = 7
""")

    def test_migration_respects_updatectl_and_ignores_foreign_features(self):
        self.run_isolated(r"""
mkdir -p /var/lib/luminusos/sysext
printf '%s\n' dummy nvidia-driver snapd ../unknown > /var/lib/luminusos/sysext/selection
migrate() {
    python3 -I -B -c 'import runpy
runtime = runpy.run_path("/usr/libexec/luminusos/sysext")
runtime["migrate_selection"]()
print(*runtime["read_selection"]())'
}
test "$(migrate)" = dummy
$sysupdate --offline --json=short features nvidia-driver | jq -e '.enabled == false'
$sysupdate --offline --json=short features snapd | jq -e '.enabled == false'
updatectl disable dummy
test -z "$(migrate)"
""")
