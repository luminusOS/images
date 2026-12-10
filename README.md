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

## NVIDIA boot opt-in

`luminus-features enable nvidia` (or `disable`) writes `Enabled=yes` (or `no`) to `/etc/sysupdate.nvidia.component.d/50-enabled.conf`; no kernel argument or initramfs change is involved, and the change applies on the next boot. The initramfs omits `nouveau`, so nothing claims the GPU until the installed system starts. There, `luminusos-nvidia-select.service` runs before device coldplug and writes `/run/modprobe.d/luminusos-nvidia.conf` to blacklist `nouveau` only when NVIDIA is enabled; otherwise `nouveau` loads normally. For one release, installations without an explicit `Enabled=` value still honor the older `luminusos.nvidia=1` kernel argument and log a deprecation notice; the `/var/lib/luminusos/nvidia/enabled` marker alone selects nothing. A component drop-in without a valid `Enabled=` value keeps `nouveau`. `luminusos.safe-mode=1` always skips NVIDIA. After `switch-root` and before `display-manager.service`, `luminusos-nvidia-handoff.service` verifies the signed driver pair against the booted image and kernel, stages firmware under `/run/luminusos/firmware`, loads the signed kernel modules, creates `/dev/nvidia*` nodes, and activates the runtime `sysext` (`luminus-nvidia.raw`). If verification or pre-load setup fails, it removes the blacklist and falls back to `nouveau`.

## Updates and trust

Images are delivered through OCI registries; releases require cosign signatures and validation evidence before promotion. Installed systems support atomic updates and rollback.

Scheduled releases publish core and workstation OCI images; installed systems take the workstation image through `bootc upgrade`. ISO and qcow2 downloads are updated only by a manual full release. The first stable release of each Fedora line must be a full release.

See the [release strategy](docs/release-strategy.md) for channels, signature verification, download checksums, and installation acceptance criteria. Shipping a trust policy alone does not establish that an installed system rejects untrusted updates.

Stable candidates come from `release/<Fedora>` branches and wait for the repository owner's approval after installation validation. See the [stable release runbook](docs/release-strategy.md#stable-release-runbook) for release operations and [rollback](docs/release-strategy.md#revert).

## Documentation

- [Architecture](ARCHITECTURE.md) — image layers, Sirius installation, and storage layout.
- [Development guide](CONTRIBUTING.md) — local builds, packaging, tests, and QEMU workflows.
- [Release strategy](docs/release-strategy.md) — candidate validation and promotion without rebuilding approved payloads.
