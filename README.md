<div align="center">
  <img src="editions/workstation/assets/logo.png" width="128" alt="Luminus OS logo" />

# Luminus OS

An immutable Fedora bootc desktop with GNOME, atomic updates, and rollback.

[Downloads](https://github.com/luminusOS/images/releases) · [Build locally](#build-locally) · [Documentation](#documentation)

</div>

## Images

- **Workstation** — GNOME desktop for PCs and notebooks, available as an installer ISO, qcow2 disk, and OCI image (`ghcr.io/luminusos/luminusos-workstation`). The ISO uses the Sirius installer.
- **Core** — shared base for Luminus OS images (`ghcr.io/luminusos/luminusos`).

> [!IMPORTANT]
> Testing releases are pre-releases. Use a disposable VM to evaluate them before installing on hardware, and back up your data.

## Build locally

Use a Linux host with Buildah and sudo access; QEMU/KVM is needed for VM testing. Install `just` (CI uses 1.46.0), Python 3.11+, and `jq`. See the [development guide](CONTRIBUTING.md) for Python dependencies and build options.

Fedora Toolbox is supported with a dedicated Buildah store on the shared home filesystem; see [toolbox storage setup](CONTRIBUTING.md#builds-inside-fedora-toolbox).

```bash
git clone https://github.com/luminusOS/images.git
cd images
just build workstation
just package workstation iso
just qemu iso
```

For a directly bootable VM disk, use `just package workstation qcow2`. To build only the shared base, use `just build core`.

For workflow changes, run the [workflow lint checks](CONTRIBUTING.md#workflow-lint), including ShellCheck and Pyflakes.

## NVIDIA driver

On testing images, enable the proprietary driver and reboot:

```sh
sudo updatectl enable nvidia-driver --now
```

`sudo updatectl disable nvidia-driver --now` and a reboot return to `nouveau`. The download is a signed `systemd-sysupdate` feature of the host, kept per kernel under `/var/lib/luminusos/nvidia/sysupdate/<kernel>/`; its transfers only write there, so `updatectl update` never updates the base system. With Secure Boot enabled the LuminusOS module key must be enrolled first (`sudo mokutil --import /usr/share/luminusos/secureboot/nvidia-module-signing.der`, then reboot). `updatectl` reports any download problem only as a generic error; `journalctl -u systemd-sysupdated -u luminusos-nvidia-fetch` has the cause, and `journalctl -u luminusos-nvidia-handoff` explains why a boot stayed on `nouveau`.

`luminusos-nvidia-fetch.service` runs when an update is staged and on a timer, so the driver for the next kernel is downloaded ahead of the reboot. It skips metered connections and also removes drivers of kernels no deployment uses. A boot without a driver for its kernel uses `nouveau`; connect and run `sudo updatectl update`.

`updatectl` cannot downgrade. The two newest revisions of a kernel are kept, and boot loads the newest one that verifies and loads. Only a revision that fails before its first module is loaded is skipped automatically. To force the older one, for example after a driver that loads and then misbehaves, write its directory name (such as `rev_620.70.06-1`) to `/etc/luminusos/nvidia-driver.pin` and reboot before updating again; from that boot on, the pinned revision is kept when newer ones arrive. Remove the file and reboot to return to the newest. A pin that names no downloaded revision of the booted kernel is ignored.

Testing images verify every `systemd-sysupdate` download made by the system services with the LuminusOS keyring, so components of your own need to be signed with it or updated by calling `systemd-sysupdate` directly.

Earlier opt-ins made with `luminus-features enable nvidia`, or with the `luminusos.nvidia=1` kernel argument, move to the `updatectl` setting on the first boot. That first boot uses `nouveau` until the driver is downloaded; reboot once more afterwards.

The initramfs omits `nouveau`, so nothing claims the GPU until the installed system starts. `luminusos-nvidia-select.service` runs before device coldplug and blacklists `nouveau` only when the feature is enabled. `luminusos.safe-mode=1` always skips NVIDIA. Before `display-manager.service`, `luminusos-nvidia-handoff.service` verifies the signed revision against the running kernel, OS release, channel and module certificate, loads the signed modules, creates `/dev/nvidia*` and activates the runtime `sysext`. If that fails before a module is loaded, it removes the blacklist and falls back to `nouveau`.

## Updates and trust

Images are delivered through OCI registries; releases require cosign signatures and validation evidence before promotion. Installed systems support atomic updates and rollback.

Scheduled releases publish core and workstation OCI images; installed systems take the workstation image through `bootc upgrade`. ISO and qcow2 downloads are updated only by a manual full release. The first stable release of each Fedora line must be a full release.

See the [release strategy](docs/release-strategy.md) for channels, signature verification, download checksums, and installation acceptance criteria. Shipping a trust policy alone does not establish that an installed system rejects untrusted updates.

Stable candidates come from `release/<Fedora>` branches and wait for the repository owner's approval after installation validation. See the [stable release runbook](docs/release-strategy.md#stable-release-runbook) for release operations and [rollback](docs/release-strategy.md#revert).

## Documentation

- [Architecture](ARCHITECTURE.md) — image layers, Sirius installation, and storage layout.
- [Development guide](CONTRIBUTING.md) — local builds, packaging, tests, and QEMU workflows.
- [Release strategy](docs/release-strategy.md) — candidate validation and promotion without rebuilding approved payloads.
