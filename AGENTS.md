# AGENTS.md

## Scope

This repository currently maintains two active editions:

- `core`: shared Fedora bootc base image.
- `workstation`: GNOME desktop image packaged as ISO and qcow2 artifacts.

The core source remains under `editions/core`, but its image name is `luminusos:<tag>` rather than a core-specific image name.

Do not add other edition scaffolding unless the package set, target devices, installer flow, and test matrix are part of the change.

## Build Commands

- Build the base image: `just build core`
- Build the workstation image: `just build workstation`
- Package all workstation artifacts: `just package workstation`
- Package one format: `just package workstation iso` or `just package workstation qcow2`
- Boot the latest ISO in QEMU: `just qemu iso`
- Install to a QEMU disk: `just qemu install`
- Boot the installed QEMU disk: `just qemu run`
- Build only the workstation ISO root image for debugging: `just build workstation-iso`
- Verify the hardware feature build and runtime contracts: `bash tests/sysext-lab.sh` (rootless Podman)

Use `image-builder` 92 or later for packaging. `just qemu install` uses `shared/bootc-image-builder.toml` as a private blueprint. Keep the build reference separate from the update channel on release disks. Disposable validation disks must still track the authenticated base digest.

Use `QEMU_RESET_DISK=1 just qemu iso` when the installer test needs a fresh disk.

`QEMU_TPM=1` and `QEMU_SECURE_BOOT=1` independently enable optional local VM features; neither is required by Sirius. They require swtpm or enrolled Secure Boot firmware respectively. Keep the same disk path to preserve per-VM TPM/NVRAM state, and do not reset NVRAM with these options. Requested features must fail explicitly when prerequisites are unavailable. Verify security state inside the guest rather than inferring it from flags.

## Script Conventions

- Repository-owned automation uses Python scripts with `.py` extensions and explicit `python3` entrypoints.
- Shared data/config inputs live in `shared/`.
- Prefer the Python standard library and subprocess argument lists; do not use `shell=True` for repository automation.
- Do not add shared helpers unless there is a concrete cross-edition need that cannot live in `core`.
- Edition scripts live under their edition, for example `editions/workstation/build.py`.
- Containerfiles may call edition scripts through a `/ctx` bind mount.
- The hardware feature build and container lab retain their existing Bash entry points. Keep their fixture metadata in `editions/workstation/features/`.
- Hardware-feature manifests and build helpers live under
  `editions/workstation/features/` and `editions/workstation/sysext/`.
  Run the isolated container lab with `bash tests/sysext-lab.sh`.

## Workstation features

Use the [NVIDIA handoff](docs/nvidia-testing-publication.md#request-a-driver-for-a-workstation-image) for driver candidates. `system-extensions` builds, tests and publishes independent prereleases. The `verify` mode checks the matching release without signing. Keep snapd artifacts private.

Use `updatectl features` and `updatectl enable ID --now` or `updatectl disable ID --now` for host features. Keep the NVIDIA transfer set independent of snapd and generic extensions. Test the interface in the disposable environment described in `integration/sysupdate/README.md`. The installed `sysext` program is an internal service worker.

## Installer Notes

The workstation ISO uses Sirius (the LuminusOS installer, consumed as a prebuilt RPM) and installs the embedded workstation image from the offline OCI layout. ISO packaging uses `luminusos-workstation:<tag>-iso` as the live root and `luminusos-workstation:<tag>` as the installed payload. The live ISO itself is not booted as a bootc deployment.

The Sirius ISO install path should use Btrfs for Linux filesystems. Keep `/usr/lib/image-builder/bootc/disk.yaml` (which controls the image-builder filesystem layout and overrides `--bootc-default-fs`) aligned with the Sirius repart templates in `files/installer/usr/share/sirius/repart.d/`. Root, home, and var stay on Btrfs. The qcow2 layout has one `root` subvolume, and neither it nor the Sirius templates use separate `var` or `home` subvolumes. `/boot` must remain ext4 because image-builder cannot generate a qcow2 with a Btrfs `/boot`. The ISO boot menu is configured through `/usr/lib/image-builder/bootc/iso.yaml`.

Sirius is configured through `/etc/sirius/distro.toml` and `/etc/sirius/sirius.toml`, installed only into the ISO live root by `editions/workstation/Containerfile.installer`. The installed workstation payload should not ship Sirius.

## Stable Releases

Scheduled releases publish OCI updates only. To prepare ISO and qcow2 downloads, or to bootstrap a stable Fedora line, dispatch `publish.yml` with `artifacts=full`.

Follow the [stable release runbook](docs/release-strategy.md#stable-release-runbook). Stable candidates come from `release/<Fedora>` and stop at the `stable` GitHub Environment. Only the repository owner approves. Agents must never approve or publish stable, accept risk exceptions, or read secret values.

## Cleanup Rules

Avoid reintroducing unused placeholders, compatibility aliases, or CI workflows. If a command is replaced, update README, architecture docs, and this file in the same change.

Do not commit changes or create pull requests from this agent workflow. Reviewing the diff, choosing what belongs in git history, committing, and opening PRs are entirely the developer's responsibility.
