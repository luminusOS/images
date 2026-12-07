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

The Workstation initramfs only attempts the staged NVIDIA driver when the kernel command line contains the exact token `luminusos.nvidia=1` and `/var/lib/luminusos/nvidia/enabled` exists. Both are required; this image does not automatically modify boot entries or firmware settings. Without the kernel argument, the initramfs leaves PCI probing untouched and Nouveau can load normally. The signed driver pair must match the booted image and kernel, and its signing key must be present in the image keyring.

The dracut module includes Python's standard library and native extensions, excluding site packages, tests, and bytecode caches; dracut installs the extensions' shared-library dependencies. A Fedora 45 test build included 16,187,809 bytes of Python standard-library files (including 4.7 MiB of native extensions); the complete compressed test initramfs was 43 MiB. Sizes depend on the installed Python and dracut packages.

## Updates and trust

Images are delivered through OCI registries; releases require cosign signatures and validation evidence before promotion. Installed systems support atomic updates and rollback.

Scheduled releases publish core and workstation OCI images; installed systems take the workstation image through `bootc upgrade`. ISO and qcow2 downloads are updated only by a manual full release. The first stable release of each Fedora line must be a full release.

See the [release strategy](docs/release-strategy.md) for channels, signature verification, download checksums, and installation acceptance criteria. Shipping a trust policy alone does not establish that an installed system rejects untrusted updates.

Stable candidates come from `release/<Fedora>` branches and wait for the repository owner's approval after installation validation. See the [stable release runbook](docs/release-strategy.md#stable-release-runbook) for release operations and [rollback](docs/release-strategy.md#revert).

## Documentation

- [Architecture](ARCHITECTURE.md) — image layers, Sirius installation, and storage layout.
- [Development guide](CONTRIBUTING.md) — local builds, packaging, tests, and QEMU workflows.
- [Release strategy](docs/release-strategy.md) — candidate validation and promotion without rebuilding approved payloads.
