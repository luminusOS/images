# Offline sysupdate integration test

This test is separate from `just test` and is not currently a CI gate.
Run it in an explicitly provisioned Linux environment with Python 3, bash, jq,
Bubblewrap with unprivileged namespaces enabled, and
`/usr/lib/systemd/systemd-sysupdate` version 257 or later. The
`Features=` transfer setting was introduced in systemd 257. Record the actual
systemd version with each result; a result on one version does not validate
other versions or the image's systemd build.

From the repository root:

```sh
bwrap --unshare-all --die-with-parent \
  --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --ro-bind "$PWD" /source --tmpfs /tmp --dev /dev --proc /proc \
  --dir /run --chdir /source --setenv PYTHONDONTWRITEBYTECODE 1 \
  --setenv HOME /tmp /usr/bin/python3 -m unittest discover \
  -s integration/sysupdate -p 'test_*.py' -v
```

The test prints its sysupdate version. It requires Bubblewrap and sysupdate; missing prerequisites or sandbox
failure cause an error, not a skip. Its Bubblewrap sandbox uses a separate
network namespace and disposable writable directories. It runs offline
`features` and `list` only; it never runs update, acquire, or installation.
The association checks use a separate NVIDIA control directory. The snapd
check places the shipped feature next to the NVIDIA transfers and confirms
that changing the snapd selection leaves the driver selection unchanged.
