# Offline sysupdate integration test

This test is separate from `just test` and is not currently a CI gate.
Run it on Fedora 45 with systemd 262.2, Python 3, bash, jq, Bubblewrap with
unprivileged user namespaces, dbus-run-session, busctl, updatectl,
systemd-sysupdated and systemd-sysupdate. Record the tested version with
each result.

From the repository root run

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s integration/sysupdate -v
```

The association tests use temporary definitions and offline metadata.
The updatectl tests run the real client and daemon inside Bubblewrap on a
private D-Bus with a disposable root, no network and local driver fixtures.
They record calls to systemctl in place of starting services. They check
selection, service failure propagation, migration and the behavior of
`--now` with and without the driver. The VM and hardware checks still need
to exercise the actual services, SELinux policy and extension mounts.
