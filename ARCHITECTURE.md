# Luminus OS Images Architecture

This document describes how the Luminus OS image repository is organized, how the bootc images are built, how workstation artifacts are packaged, how the live ISO starts the installer, and how the installed system is prepared for first boot.

The repository currently has two active editions:

- `core`: shared Fedora bootc base image, published as `luminusos:<tag>`.
- `workstation`: GNOME desktop image, published as `luminusos-workstation:<tag>` and packaged as ISO and qcow2 artifacts.

Additional edition scaffolding should not be added unless package scope, target devices, installer behavior, and test coverage are part of the same design.

## Architecture Goals

- Build on Fedora bootc.
- Deliver systems as versioned OCI images.
- Keep the installed workstation payload separate from the ISO live root image.
- Use Sirius only for the live ISO installation experience.
- Use GNOME Initial Setup after installation for creation of the real local user.
- Keep live-only state out of the installed workstation payload.
- Keep Btrfs storage layout aligned across the Sirius ISO install path and the qcow2 config.
- Preserve `bootc upgrade` behavior through the installed target image reference.
- Keep package installation as an image-build concern; package changes ship as a new OCI image via `bootc upgrade`.

## High-Level View

```mermaid
flowchart TD
    Fedora["Fedora bootc base<br/>registry.fedoraproject.org/fedora-bootc"]
    Core["core image<br/>luminusos:<tag>"]
    Shared["shared inputs<br/>Flatpak refs + image-builder config"]
    Aurora["Aurora Shell release<br/>GNOME extension zip"]
    Sirius["Sirius installer<br/>prebuilt RPM from GitHub release"]
    Gnome["GNOME workstation module"]
    Workstation["workstation image<br/>luminusos-workstation:<tag>"]
    Installer["installer image<br/>luminusos-workstation:<tag>-iso"]
    ISO["ISO artifact<br/>generic-iso"]
    QCOW2["qcow2 artifact"]
    Live["Live ISO runtime"]
    Installed["Installed runtime"]

    Fedora --> Core
    Core --> Workstation
    Shared --> Workstation
    Aurora --> Workstation
    Gnome --> Workstation
    Workstation --> Installer
    Sirius --> Installer
    Installer --> ISO --> Live --> Installed
    Workstation --> QCOW2 --> Installed
```

## Repository Layout

```text
.
├── AGENTS.md
├── ARCHITECTURE.md
├── Justfile
├── README.md
├── .just/
│   ├── build.just
│   ├── common.just
│   ├── package.just
│   └── qemu.just
├── config/
│   └── versions.env
├── editions/
│   ├── cast/
│   ├── core/
│   │   └── Containerfile
│   ├── education/
│   ├── mobile/
│   ├── play/
│   └── workstation/
│       ├── assets/
│       ├── Containerfile
│       ├── Containerfile.installer
│       ├── build.py
│       └── files/
│           ├── installer/
│           └── system/
├── shared/
│   ├── bootc-image-builder.toml.example
│   ├── flatpaks
│   └── scripts/
└── tools/
    ├── config-value.py
    ├── install-qemu.py
    ├── package-artifact.py
    ├── qemu_common.py
    └── qemu.py
```

## Naming And Scope

| Area | Convention |
| --- | --- |
| Core image | `luminusos:<tag>` |
| Workstation image | `luminusos-workstation:<tag>` |
| Fedora version | Controlled by `LOS_FEDORA_VERSION`; the default lives only in `config/versions.env`. |
| Local tag | `testing-<fedora>.<YYYYMMDD>` unless `LOS_TAG` is set. |
| OS version | `LOS_TAG` without the `testing-` prefix (`<fedora>.<YYYYMMDD>` by default) unless `LOS_VERSION` is set; channel-neutral so promoted stable builds are not labelled testing. |
| Shared data/config | Stored in `shared/`; inputs include Flatpak refs and the local image-builder blueprint. |
| Workstation overlays | Installed files live under `files/system/`; live-only files live under `files/installer/`. Both mirror `/`. |
| Desktop build script | `editions/workstation/build.py`, called with `python3` from the workstation Containerfile. |
| Artifact packaging | Handled by `image-builder` through `just package workstation`. |
| Local VM testing | Handled by `tools/qemu.py` and `tools/install-qemu.py`. |

## Build Inputs

| Variable | Default | Purpose |
| --- | --- | --- |
| `LOS_BASE` | `registry.fedoraproject.org/fedora-bootc:<fedora>@<digest>` | Pinned base image for the core edition. |
| `LOS_FEDORA_VERSION` | From `config/versions.env` | Fedora release version used for base images, DNF repos and tags. |
| `LOS_FEDORA_BOOTC_DIGEST` | From `config/versions.env` | Fedora bootc composition for local builds. CI resolves the current digest with `python3 tools/fedora-bootc-digest.py`. If the configured digest is no longer available, set `LOS_FEDORA_BOOTC_DIGEST=$(python3 tools/fedora-bootc-digest.py 45)`. |
| `LOS_REGISTRY` | `localhost` | Registry prefix for local builds. |
| `LOS_TAG` | `testing-<fedora>.<date>` | Local image tag. |
| `LOS_VERSION` | `LOS_TAG` without the `testing-` prefix | Version written to `VERSION`, `BUILD_ID`, `IMAGE_VERSION`, and bootloader entries. |
| `LOS_NAME` | `LuminusOS` | OS name written to os-release. |
| `LOS_PRETTY_NAME` | `Luminus OS` | Base pretty OS name; active editions append their edition name and `LOS_VERSION` for bootloader entries. |
| `LOS_WORKSTATION_TARGET_IMAGE` | `…:testing-<fedora>`, or `…:<fedora>` when `UPDATE_CHANNEL=stable` | Installed bootc update reference. |
| `SIRIUS_VERSION` | From `config/versions.env` | Sirius release installed into the live installer from the Luminus RPM repository (`-rc.N` versions come from the testing channel, final versions from stable). |
| `SIRIUS_RPM_VERSION` | From `config/versions.env` | Package version requested from the repository (`1.0.5~rc.2` for `1.0.5-rc.2`). |
| `LOS_FORCE_CORE` | `0` | Rebuild core even if the local stamp is unchanged. |
| `LOS_SKIP_FLATPAKS` | `0` | Skip Flatpak installation during workstation build. |

## Justfile Flow

The root `Justfile` is the operational entry point and keeps the shared image tags, cleanup, and quality recipes. The `.just/` directory separates the build, packaging, and QEMU flows into thematic modules while preserving the public commands documented below.

```mermaid
flowchart TD
    Start["just <recipe>"]
    Build["just build <edition>"]
    Package["just package workstation [format]"]
    Qemu["just qemu <target>"]
    Clean["just clean / clean-all"]

    Start --> Build
    Start --> Package
    Start --> Qemu
    Start --> Clean

    Build --> Edition{"edition"}
    Edition -->|core| BuildCore["buildah bud --layers<br/>editions/core/Containerfile"]
    Edition -->|workstation| CoreStamp{"core stamp changed<br/>or local image missing?"}
    CoreStamp -->|yes| BuildCore
    CoreStamp -->|no| ReuseCore["reuse local core image"]
    BuildCore --> SquashCore["post-build squash<br/>buildah commit --squash"]
    SquashCore --> BuildWorkstation["buildah bud --layers<br/>editions/workstation/Containerfile"]
    ReuseCore --> BuildWorkstation
    BuildWorkstation --> SquashWorkstation["post-build squash<br/>buildah commit --squash"]

    Package --> ImageExists{"workstation image exists?"}
    ImageExists -->|no| PackageError["error: build workstation first"]
    ImageExists -->|yes| PackageSquash["squash local image<br/>before image-builder"]
    PackageSquash --> Format{"format"}
    Format -->|iso| ISO["image-builder<br/>generic-iso"]
    Format -->|qcow2| QCOW2["image-builder<br/>qcow2"]
    Format -->|all| ISO
    Format -->|all| QCOW2

    Qemu --> Target{"target"}
    Target -->|iso| QemuISO["tools/qemu.py iso"]
    Target -->|install| QemuInstall["tools/install-qemu.py"]
    Target -->|run| QemuRun["tools/qemu.py disk<br/>.test/install-disk.qcow2"]
```

## Core Image

The core image is the shared bootc base. It starts from Fedora bootc and leaves downstream editions with a ready bootc foundation.

Main file: `editions/core/Containerfile`.

Responsibilities:

- Set `/etc/dnf/vars/releasever` and `/etc/yum/vars/releasever`.
- Inherit bootc base packages from Fedora bootc.
- Update `/usr/lib/os-release` branding and image version.
- Copy `shared/trust/` (signature policy, public key and sigstore attachment opt-in).
- Install firewalld, disable TCP SSH (`sshd.service`, `sshd.socket`) and remove SSH from the public zone. `sshd@.service` and `systemd-ssh-generator` stay available for the ephemeral vsock validation channel.
- Recover RPM database state when the container build path leaves a temporary rebuild database.
- Run final cleanup (DNF caches, logs, temporary files).
- Verify `bootc`, closed TCP SSH (including that `ssh.socket` is not enabled), the preserved vsock SSH units and the attachment opt-in, then run `bootc container lint`.

```mermaid
flowchart TD
    Fedora["Fedora bootc base"]
    Vars["write releasever vars"]
    Branding["os-release branding"]
    Rpmdb["inline rpmdb recovery"]
    Cleanup["final cleanup"]
    Lint["verify bootc<br/>bootc container lint"]
    Output["luminusos:<tag>"]

    Fedora --> Vars --> Branding --> Rpmdb --> Cleanup --> Lint --> Output
```

## Shared Data

| File | Role |
| --- | --- |
| `shared/flatpaks` | Flatpak refs installed into workstation unless `LOS_SKIP_FLATPAKS=1`; related refs are not preinstalled so GPU-specific runtimes are resolved on the installed system. |
| `editions/workstation/files/system/etc/yum.repos.d/luminus*.repo` | The Luminus RPM repository on the system: `luminus` (stable, enabled) and `luminus-testing` (disabled). Packages and metadata are checked against the channel keys in `shared/rpm-keys/`, installed to `/usr/share/luminus/rpm-keys/`. The live installer build installs Sirius from this repository instead of downloading the RPM. |
| `editions/workstation/files/system/usr/libexec/luminus-flatpak-remotes` | Boot-time service that adds the Luminus application remote (`luminus` on stable, `luminus-testing` on testing) to the system Flatpak installation. The channel comes from the booted bootc image tag (`testing-*` is testing) unless `/etc/luminus/flatpak-channel` names one. It installs no applications and never changes an existing remote, so updated systems keep their remotes and a remote with the same name and another URL is left alone. The `.flatpakrepo` files under `usr/share/luminus/flatpak` come from the `flatpak-repo` descriptors. |
| `shared/bootc-image-builder.toml.example` | Template for the gitignored local `shared/bootc-image-builder.toml` used by the direct QEMU install path (test user credentials stay out of git). |
| `shared/scripts/` | Build-time helper scripts (rpmdb repair, releasever pin, os-release branding, initramfs rebuild, session-modes patch) bind-mounted into every edition build. |
| `config/versions.env` | Shared Fedora, Aurora Shell, Sirius, and primary Fedora branch defaults consumed by Just and GitHub Actions. |

## Workstation Image

The workstation image is built by `editions/workstation/Containerfile`. It is used as:

- The bootc payload installed by Sirius.
- The source image for qcow2 artifacts.

The ISO live root is built by `editions/workstation/Containerfile.installer` as `luminusos-workstation:<tag>-iso`. It starts from the workstation image, then adds the live-only installer packages, Sirius, GNOME live session files, and the image-builder ISO config. The normal workstation image is also embedded as the install payload.

The workstation Containerfile has four stages:

1. `ctx-scripts`: shared build helpers.
2. `ctx-workstation-script`: edition build script context.
3. `ctx-flatpaks`: shared Flatpak refs from `shared/flatpaks`.
4. Final workstation stage: starts from core and installs installed-system boot packages, Plymouth, GNOME, Aurora Shell, Flatpaks, qcow2 image-builder config, and first-boot cleanup.

```mermaid
flowchart TD
    ScriptCtx["ctx-workstation-script<br/>editions/workstation/build.py"]
    FlatpakCtx["ctx-flatpaks<br/>shared/flatpaks"]
    FilesCtx["system overlay<br/>files/system"]
    CoreImage["core image<br/>luminusos:<tag>"]
    BootPkgs["installed boot packages<br/>kernel, dracut, grub, shim, bootc, toolbox, flatpak, plymouth"]
    Plymouth["install Lucent Plymouth theme"]
    Dracut["rebuild installed initramfs<br/>with plymouth"]
    CopyAurora["install Aurora Shell"]
    PatchAurora["patch metadata<br/>session-modes includes initial-setup"]
    GnomeBuild["editions/workstation/build.py"]
    Flatpaks["optional Flatpak installation"]
    ValidateAurora["compile schemas<br/>validate shell version + session mode"]
    Lint["bootc container lint"]
    Output["luminusos-workstation:<tag>"]

    ScriptCtx --> GnomeBuild
    FilesCtx --> GnomeBuild
    FlatpakCtx --> Flatpaks
    CoreImage --> BootPkgs --> Plymouth --> Dracut --> CopyAurora --> PatchAurora --> GnomeBuild
    GnomeBuild --> Flatpaks --> ValidateAurora --> Lint --> Output
```

## Plymouth

The workstation image installs Plymouth and the `lucent` boot splash under `/usr/share/plymouth/themes/lucent`. The theme assets are adapted from the Plymouth theme in `https://github.com/luminusOS/orchiis`, but the local theme identity is `lucent`.

Runtime configuration:

- `/etc/plymouth/plymouthd.conf` sets `Theme=lucent`, `ShowDelay=0`, and `DeviceTimeout=8`.
- `/etc/dracut.conf.d/10-luminusos-plymouth.conf` forces Plymouth configuration into the initramfs.
- `/usr/lib/dracut/dracut.conf.d/90-luminusos-nouveau.conf` omits `nouveau` from the initramfs so the optional NVIDIA driver can be enabled or disabled from the installed system. Boot splash and LUKS prompt use the other KMS drivers or the firmware framebuffer until `nouveau` loads from the root filesystem.
- `/usr/lib/bootc/kargs.d/10-luminusos-splash.toml` provides default installed-system splash kernel arguments through bootc.
- `/usr/lib/image-builder/bootc/iso.yaml` in the installer image provides the live ISO splash kernel arguments.

The workstation initramfs is rebuilt without live modules. The installer image rebuilds its own initramfs with `dmsquash-live` modules so the ISO can boot as a live environment.

## Aurora Shell

Aurora Shell, elastic-swap, appimage-thumbnailer and ddcutil-service are installed with `dnf` from the Luminus RPM repository, whose packages are signed with the channel key. Aurora Shell is installed as `gnome-shell-extension-aurora-shell`. The workstation image patches `metadata.json` for the normal user session and GNOME Initial Setup; the installer image adds the custom live installer session:

```json
"session-modes": ["initial-setup", "live-installer", "user"]
```

The live installer and GNOME Initial Setup shell modes inherit from `user` so the normal GNOME Shell extension system is active, then disable overview/run-dialog behavior for their constrained sessions. Both list Aurora Shell in `enabledExtensions`.

| Runtime | Extension state | Module state |
| --- | --- | --- |
| Live ISO | Loaded in `live-installer` shell mode so its CSS is applied. | Modules are disabled through the live dconf database. |
| GNOME Initial Setup | Loaded in `initial-setup` shell mode. | Aurora Menu is disabled through the Initial Setup dconf profile; other extension defaults apply. |
| Installed system | Loaded in normal `user` mode. | Extension defaults apply. |

Aurora Shell is enabled through GNOME Shell's native extension paths: live and Initial Setup sessions use their shell mode `enabledExtensions`, while normal user sessions use the image's compiled GNOME defaults and dconf defaults. No user service forces the extension on after login, so installed users can later change their extension state normally.

## Installer Image

`editions/workstation/Containerfile.installer` builds the ISO live root from the workstation image. It adds live-only packages, installs Sirius from the prebuilt RPM published on the [sirius GitHub releases](https://github.com/luminusOS/sirius/releases), applies the live GNOME session, and installs the LuminusOS Sirius configuration. The image-builder ISO rootfs is sized large enough to copy the live root with Flatpaks and then carry the embedded workstation install payload.

The final stage squashes the live root into a single layer (`FROM scratch` + `COPY --from=live / /`). image-builder/osbuild deploys the ISO live root without applying OCI whiteout semantics, so layered input leaks `.wh.*` files from lower layers into the live rootfs as real, empty files. In the incident that motivated this, an empty `/usr/share/dbus-1/system.d/.wh.org.projectatomic.rpmostree1.conf` (from an rpm-ostree removal) broke dbus-broker and left the live boot on a black screen before GDM. The final verification step fails the build if any `.wh.*` file survives.

The Sirius RPM ships the binary, the polkit action, the desktop file, and generic default configs. The installer stage then replaces the generic configs with the LuminusOS ones: `/etc/sirius/distro.toml` and `/etc/sirius/sirius.toml` (templated with the payload image references), the LuminusOS repart templates under `/usr/share/sirius/repart.d/`, branding, and the live polkit rule.

## GNOME Workstation Setup

Main file: `editions/workstation/build.py`.

Responsibilities:

- Install `accountsservice`, `gdm`, `gnome-initial-setup`, `gnome-shell`, `gnome-backgrounds`, `nautilus`, and `sushi`.
- Install the Fedora GStreamer plugins `gstreamer1-plugins-good`, `gstreamer1-plugins-bad-free`, `gstreamer1-plugin-openh264` (with `openh264` from the `fedora-cisco-openh264` repository), and `gstreamer1-plugin-libav`, so host apps can play MP4/H.264 and AAC media.
- Prepare `/boot/efi` and `/boot/loader/entries`.
- Disable GNOME Software autostart and search provider.
- Disable GNOME app folders so core apps such as Files and Software appear in the app grid directly.
- Compile GLib schemas and update dconf.
- Set graphical boot and GDM display manager links.
- Write installed defaults for `/etc/hostname` and GDM Initial Setup.

```mermaid
flowchart TD
    Files["copy static GNOME files"]
    Packages["install GNOME packages"]
    Schemas["glib-compile-schemas<br/>dconf update"]
    GDM["graphical.target<br/>display-manager.service"]
    Hostname["installed /etc/hostname"]
    InitialSetup["InitialSetupEnable=true"]

    Files --> Packages --> Schemas --> GDM --> Hostname --> InitialSetup
```

## Live ISO Runtime

The live ISO is not itself a bootc deployment. It is generated from the workstation installer image, and the normal workstation image is embedded into container storage as the installable payload.

### Live-Only Files

| File | Purpose |
| --- | --- |
| `/etc/hostname` | Marks the live root as `localhost-live`; the installed payload uses `luminus`. |
| `/etc/gdm/custom.conf` | Enables `liveuser` autologin and selects `live-installer.desktop`. |
| `/var/lib/AccountsService/users/liveuser` | Pins `liveuser` to the installer session. |
| `/usr/share/wayland-sessions/live-installer.desktop` | Registers the Wayland session. |
| `/usr/share/gnome-session/sessions/live-installer.session` | Defines the GNOME session with `Kiosk=true`. |
| `/usr/lib/systemd/user/gnome-session@live-installer.target.d/live-installer.session.conf` | Requires GNOME Shell in `live-installer` mode and wants Sirius. |
| `/usr/lib/systemd/user/gnome-session@live-installer.target.wants/luminusos-sirius.service` | Vendor-enables Sirius for the live installer session target. |
| `/usr/share/gnome-shell/modes/live-installer.json` | Defines the custom shell mode and forces Aurora Shell enabled. |
| `/usr/lib/systemd/user/luminusos-sirius.service` | Starts Sirius in the live user session. |
| `/etc/dconf/db/local.d/00-iso-live-mode` | Live ISO GNOME Shell and Aurora Shell module defaults. |
| `/usr/share/polkit-1/rules.d/50-sirius-live.rules` | Lets `liveuser` run the privileged Sirius install action without authentication. |

```mermaid
flowchart TD
    BootISO["boot ISO"]
    LiveRoot["live root<br/>rd.live.image"]
    Systemd["systemd"]
    GDM["gdm.service"]
    Autologin["autologin liveuser"]
    DesktopFile["live-installer.desktop"]
    GnomeSession["gnome-session<br/>--session live-installer"]
    Kiosk["live-installer.session<br/>Kiosk=true"]
    ShellMode["org.gnome.Shell@live-installer<br/>parentMode=user<br/>overview disabled"]
    Aurora["Aurora Shell loaded<br/>CSS applied"]
    SiriusService["luminusos-sirius.service"]
    Sirius["/usr/bin/sirius"]

    BootISO --> LiveRoot --> Systemd --> GDM --> Autologin --> DesktopFile --> GnomeSession --> Kiosk
    Kiosk --> ShellMode --> Aurora
    Kiosk --> SiriusService --> Sirius
```

## Live Installer Session

The live installer session is named `live-installer`.

It combines:

- A Wayland session desktop file.
- A GNOME session file with `Kiosk=true`.
- A GNOME Shell mode file named `live-installer.json`.
- A user systemd target drop-in that starts Shell as `org.gnome.Shell@live-installer.service`.
- A user systemd service that starts Sirius (`luminusos-sirius.service`).

The shell mode inherits from `user` to keep regular extension loading behavior. It then overrides the interactive surface so the installer session remains constrained:

- `hasOverview=false`
- `hasRunDialog=false`
- no left or center panel items
- right-side accessibility, keyboard, and quick settings items only
- Aurora Shell listed in `enabledExtensions`

## Sirius In The Live ISO

Sirius starts through `luminusos-sirius.service`, which executes `/usr/bin/sirius` directly in the live user session. The unprivileged UI collects the user's choices; the actual install runs as `pkexec sirius run-playbook`, allowed without authentication for `liveuser` by `50-sirius-live.rules` (action id `io.sirius.Installer.run-playbook`).

Main install configuration in `/etc/sirius/distro.toml`:

```toml
[bootc]
image = "containers-storage:<workstation-image>"
target_imgref = "<target-update-ref>"
enforce_sigpolicy = false
kargs = ["rhgb", "quiet", "splash"]
args = ["--skip-fetch-check"]

[disk]
repart_dir = "/usr/share/sirius/repart.d"
```

`image` points at the payload embedded in the live ISO as an OCI layout (`oci:/usr/lib/luminusos/payload.oci:latest`, see [Install Memory Staging](#install-memory-staging)); `target_imgref` is the reference the installed system uses for future `bootc upgrade`. `/etc/sirius/sirius.toml` gates the wizard: keyboard/timezone/user pages are disabled (GNOME Initial Setup owns user creation) and diagnostics require UEFI, ≥2 GiB usable RAM, and enough disk space.

## Installation Flow

```mermaid
flowchart TD
    User["user in live ISO"]
    SiriusUI["Sirius UI (unprivileged)"]
    Disk["target disk selection"]
    Pkexec["pkexec sirius run-playbook"]
    Repart["systemd-repart<br/>Sirius templates"]
    Mounts["mount ESP, boot, root"]
    BootcInstall["bootc install to-filesystem"]
    Payload["containers-storage payload image"]
    TargetRoot["target root"]
    PayloadDefaults["installed defaults from payload"]
    Done["installed system"]

    User --> SiriusUI --> Disk --> Pkexec --> Repart --> Mounts --> BootcInstall
    Payload --> BootcInstall
    BootcInstall --> TargetRoot --> PayloadDefaults --> Done
```

## Disk Layout

The Sirius ISO install storage model must remain aligned across:

- `/usr/lib/image-builder/bootc/disk.yaml` in the workstation image (btrfs root), which image-builder uses for both the ISO install path and direct qcow2 artifacts; it overrides `--bootc-default-fs`.
- Sirius repart templates under `/usr/share/sirius/repart.d/`.

Expected layout:

```mermaid
flowchart TD
    Disk["GPT disk"]
    BIOS["1 MiB<br/>BIOS boot partition"]
    ESP["512 MiB<br/>vfat ESP<br/>/boot/efi"]
    Boot["1–2 GiB<br/>ext4<br/>/boot"]
    Root["remaining space<br/>Btrfs"]
    RootSubvol["root subvolume<br/>/ (sysroot)"]
    Var["ostree stateroot var<br/>/var, /var/home"]

    Disk --> BIOS
    Disk --> ESP
    Disk --> Boot
    Disk --> Root
    Root --> RootSubvol
    RootSubvol --> Var
```

The Btrfs partition has a single `root` subvolume. `/var` (and `/var/home`, which `/home` links to) is the ostree stateroot directory inside it, bind-mounted by the boot. Like the Sirius templates, which create no subvolumes, it has no separate `var` or `home` subvolume: a new `var` subvolume mounted at `/var` starts empty with an unlabeled root and hides the `/var` bootc prepared, so first-boot services such as `systemd-random-seed` are denied by SELinux.

## Live-To-Installed Transition

The installed system comes from the normal workstation payload, not from the live ISO root. Live-only installer files stay out of the payload image: the payload never contained them, because Sirius, its configs, and the live session files are only added to the `-iso` live root image.

```mermaid
flowchart TD
    InstallDone["bootc install completed"]
    PayloadReady["payload provides<br/>hostname + GDM Initial Setup"]
    FirstBoot["first installed boot"]
    GIS["GNOME Initial Setup"]
    User["real local user created"]
    NormalSession["normal GNOME login"]

    InstallDone --> PayloadReady --> FirstBoot
    FirstBoot --> GIS
    GIS --> User --> NormalSession
```

### Live-Only Isolation

The workstation payload never contains live-only installer artifacts: Sirius, its configs (`/etc/sirius/`), the live polkit rule, the `live-installer` session files, and the `liveuser` autologin setup are added only in `Containerfile.installer`, on top of the payload image. The bootc install path deploys the clean payload image, so no exclusion list is needed: live files simply never existed in the payload.

Sirius itself belongs to the installer image, not to the installed workstation payload.

## GNOME Initial Setup

After installation:

- `/etc/gdm/custom.conf` contains `InitialSetupEnable=true`.
- The installed payload does not ship the live installer session.
- The installed payload does not ship `liveuser`.
- GDM starts GNOME Initial Setup so the real local user can be created.

```mermaid
flowchart TD
    Boot["installed boot"]
    GDM["GDM"]
    Initial{"InitialSetupEnable=true?"}
    GIS["GNOME Initial Setup"]
    CreateUser["create local user"]
    Login["normal GNOME login"]

    Boot --> GDM --> Initial
    Initial -->|yes| GIS --> CreateUser --> Login
    Initial -->|no| Login
```

## Install Memory Staging

`generic-iso` can embed the installer payload as a `containers-storage` blob. `bootc install` can't stream that directly: containers/storage keeps layers already unpacked on disk, so install has to re-diff and re-tar each layer into a large `/var/tmp` staging area (~2.5 GiB compressed) before it can deploy them. On a live ISO, `/var/tmp` has nowhere to go but RAM, which is why installs used to need a dedicated tmpfs and a ~5 GiB RAM gate.

Instead, the payload is embedded in the `-iso` container image itself as an **OCI layout** at `/usr/lib/luminusos/payload.oci`. The build prepares `.test/payload.oci` beforehand: testing CI acquires the verified same-run workstation OCI artifact and changes only its index reference to `latest`, preserving the manifest and blobs; local and stable paths export the payload with Skopeo. `Containerfile.installer` copies the layout into the live root. OCI layout blobs are already ready-made layer tarballs, so `bootc install --source-imgref oci:/usr/lib/luminusos/payload.oci:latest` (set in `distro.toml`) streams them straight to the target disk, with no re-tar, no large staging area, and no image-builder payload-embedding support required at all.

The `:latest` suffix is load-bearing: `skopeo copy oci:...` strips it from the on-disk directory name and records it as the `org.opencontainers.image.ref.name` annotation in `index.json`, which is what makes the `:latest` reference resolvable. The container build fails its final verification if the annotation is missing.

The Sirius diagnostics gate (`min_ram_gib = 2`) only needs to cover the live GNOME session now.

## Workstation Artifact Packaging

`just package workstation` and `just qemu install` use `tools/package-artifact.py` to call `image-builder`. Hosted builds run the same script in a digest-pinned Fedora 45 image. Before starting a privileged container, the launcher checks the registry path, channel, manifest digest and `linux/amd64` platform. Only private candidate builds mount the temporary registry file in the container. The mount probe runs before Podman pulls the payload.

### ISO

Conceptual command:

```bash
sudo image-builder build \
  --output-dir . \
  --output-name luminusos-workstation-<tag>.iso \
  --bootc-ref <workstation-iso-image> \
  generic-iso
```

`--bootc-ref` defines the live root and points at `luminusos-workstation:<tag>-iso`. The installer payload is already embedded in that image as an OCI layout (see [Install Memory Staging](#install-memory-staging)), so no payload flag is passed to image-builder.

### qcow2

Conceptual command:

```bash
sudo image-builder build \
  --output-dir . \
  --output-name luminusos-workstation-<tag>.qcow2 \
  --bootc-ref <workstation-image> \
  --bootc-target-ref ghcr.io/luminusos/luminusos-workstation:<channel-line> \
  qcow2
```

For a release, `--bootc-ref` pins the candidate and `--bootc-target-ref` records the published update channel (`testing-45` or `45` for Fedora 45). The disk smoke test checks the booted and configured references in `bootc status --json`. A disposable upgrade test starts from the exact published base and keeps that digest as its origin until the validation driver switches images.

The direct qcow2 artifact uses `/usr/lib/image-builder/bootc/disk.yaml`. It keeps root, `/var` and home on the single Btrfs `root` subvolume, but `/boot` is ext4 because image-builder qcow2 generation does not support Btrfs for `/boot`.

```mermaid
flowchart TD
    Workstation["workstation image"]
    PayloadOCI["payload OCI layout<br/>.test/payload.oci"]
    ISOBuilder["image-builder<br/>generic-iso"]
    QCOW2Builder["image-builder<br/>qcow2"]
    BootcRef["--bootc-ref"]
    WorkstationISO["workstation ISO root<br/>luminusos-workstation:&lt;tag&gt;-iso"]
    ISO["luminusos-workstation-<tag>.iso"]
    QCOW2["luminusos-workstation-<tag>.qcow2"]
    LastISO[".test/last-iso"]
    LastQCOW2[".test/last-qcow2"]

    Workstation --> PayloadOCI --> WorkstationISO --> BootcRef --> ISOBuilder
    ISOBuilder --> ISO --> LastISO
    Workstation --> QCOW2Builder --> QCOW2 --> LastQCOW2
```

## Container CI Responsibilities

`.github/workflows/build-containers.yml` (Image Build Validation) is the read-only build validation entry point. Its manual dispatch accepts `build_installer`, a boolean defaulting to `false`; only an explicit manual opt-in enables the installer, and `publish: false` remains enforced. Push and pull-request validation do not enable the installer. `containers.yml` (Image Build Orchestration) resolves metadata and explicitly orchestrates core → workstation → installer. `installer.yml` (Installer Image Build) owns the live-root construction and payload preparation. The installer is a live root for workstation, not a separate edition. Aggregate titles describe operations rather than enumerating editions; leaf jobs identify the image being built. Renaming visible job titles requires migrating any matching required-check contexts in repository protections.

The workflow helpers separate three responsibilities:

- `core_reuse.py hash|select` fingerprints core inputs and selects a signed, compatible core image when reuse is requested.
- `image_archive.py save|load` transports any built image between jobs, verifying the archive SHA-256 before loading and the local image ID afterward. A local image ID is not a registry manifest digest.
- `oci_layout.py fetch-payload` acquires the same-run workstation OCI artifact for testing, requires its expected manifest digest, and remaps only the index reference to `latest`.

New editions based on core or workstation should declare their actual parent through explicit job dependencies and verified archive handoffs. Keep edition-specific Containerfiles and build arguments explicit; do not route unrelated edition operations through core reuse or installer helpers. No additional edition definitions or generic dependency engine are needed for the current two editions.

`publish.yml` owns publication, signing and promotion, not the read-only build workflow. Each channel builds candidates on its own source line, `main` for testing and `release/<fedora>` for stable. Scheduled releases prepare only core and workstation OCI images; installed systems consume the workstation image through `bootc upgrade`. The chains verify the signed kind before advancing a scheduled candidate. Installation validation switches a disposable disk, built from the newest signed published release of the line, to the candidate, and promotion preserves the validated digests. A manual `publish.yml` dispatch with `artifacts=full` adds the installer, ISO and qcow2; only full publication writes downloads or updates the download index. See the [release strategy](docs/release-strategy.md).

## Local QEMU Testing

The repository supports two local VM paths:

- Boot an ISO and install manually through Sirius.
- Install a bootc image directly into a qcow2 disk with `image-builder`, then boot that disk.

```mermaid
flowchart TD
    Build["just build workstation"]
    PackageISO["just package workstation iso"]
    QemuISO["just qemu iso"]
    ManualInstall["install through Sirius"]
    QemuRun["just qemu run"]

    DirectInstall["just qemu install"]
    InstallScript["tools/install-qemu.py"]
    Packager["tools/package-artifact.py"]
    Disk[".test/install-disk.qcow2"]

    Build --> PackageISO --> QemuISO --> ManualInstall --> QemuRun
    Build --> DirectInstall --> InstallScript --> Packager --> Disk --> QemuRun
```

`python3 tools/qemu.py iso`:

- Selects ISO through `QEMU_ISO_PATH`, `.test/last-iso`, or the newest root-level ISO.
- Creates or reuses `.test/install-disk.qcow2`.
- Boots with OVMF UEFI by default.
- Uses AHCI/SATA by default for firmware compatibility.
- Enables serial logging and `.test/qemu.log` when `QEMU_DEBUG != 0`.

`python3 tools/qemu.py disk`:

- Selects `QEMU_DISK_PATH`, `.test/last-qcow2`, the newest root-level qcow2, or the legacy `.test/disk.qcow2`, in that order.
- `just qemu run` uses `.test/install-disk.qcow2` and resets legacy NVRAM by default, except when TPM or Secure Boot is explicitly requested.

`QEMU_TPM=1` and `QEMU_SECURE_BOOT=1` are independent opt-in local VM features; both default to `0`. The launcher supervises QEMU and, when requested, `swtpm`, holding a per-disk lock across reset, creation and execution. Optional TPM and firmware state live under `.test/qemu-vms/<sha256-of-canonical-disk-path>/`, separate from the legacy NVRAM file. Secure Boot selects a QEMU-described raw q35 UEFI firmware pair with enrolled keys and SMM support. Firmware state persists across ISO installation and installed boot; guest-side verification is still required because persistent NVRAM is mutable. These options neither make TPM/Secure Boot mandatory in Sirius nor establish EAC Linux v2 compliance. See [the local testing guide](CONTRIBUTING.md#optional-tpm-20-and-secure-boot) for commands and dependencies.

`python3 tools/install-qemu.py`:

- Acquires the same disk lock as the VM launcher.
- Passes the private `shared/bootc-image-builder.toml` file as the user blueprint.
- Checks the staged disk before replacing `.test/install-disk.qcow2` and its ownership marker.

## Runtime States

```mermaid
stateDiagram-v2
    [*] --> ImageBuild
    ImageBuild --> LiveISO: generic-iso
    ImageBuild --> QCOW2: qcow2
    LiveISO --> Installing: Sirius
    Installing --> InstalledPrepared: bootc install to-filesystem
    InstalledPrepared --> InitialSetup: GDM InitialSetupEnable
    InitialSetup --> InstalledReady: user created
    QCOW2 --> InstalledReady
    InstalledReady --> Updated: bootc upgrade
```

| State | Indicator | Behavior |
| --- | --- | --- |
| Live ISO | `/etc/hostname = localhost-live` | `liveuser` autologin, `live-installer` session, Sirius visible and autostarted. |
| Installed prepared | `/etc/gdm/custom.conf` with `InitialSetupEnable=true` | Workstation payload deployed, bootloader configured, GNOME Initial Setup enabled. |
| Installed ready | Real user exists | Normal GNOME login, Aurora Shell defaults, no Sirius installer app. |

## Updates

The installed system is a closed bootc deployment. Its update reference comes from `target_imgref` in `/etc/sirius/distro.toml` during installation, and normal updates are performed with `bootc upgrade` against that OCI reference.

Package changes must be made in the Containerfiles or build scripts and delivered as a new OCI image.

Updates are downloaded automatically. `bootc-fetch-apply-updates.timer` (1 hour after boot, then every 8 hours) is enabled, and a drop-in replaces `bootc upgrade --apply` with `bootc upgrade`. The new image is staged and takes effect on the next reboot, so the desktop is never restarted by an update. The service is skipped while any NetworkManager device reports a metered connection.

Installed systems track the channel named by `UPDATE_CHANNEL` in the build's `config/versions.env`, for both local builds and the `publish` workflow:

| `UPDATE_CHANNEL` | `target_imgref` |
| --- | --- |
| `testing` | `ghcr.io/luminusos/luminusos-workstation:testing-<fedora>` |
| `stable` | `ghcr.io/luminusos/luminusos-workstation:<fedora>` |

Release metadata lives in `config/releases.env` on `main` and is read by every branch (see [docs/release-strategy.md](docs/release-strategy.md)):

- `SUPPORTED_RELEASES`: releases that may be built.
- `LATEST_RELEASE`: the only release allowed to move the floating `testing` and `latest` tags and to write `<channel>/latest.json` on the download site.
- `STABLE_LINES`: releases with an active `release/<fedora>` line. A stable build runs only on that branch, and only when its release is listed here on `main`; the branch's own `config/versions.env` sets `UPDATE_CHANNEL=stable`.

`auto-testing` checks the Fedora base on `main`. Automatic builds are candidates, not evidence that a release has passed installation or update tests. `python3 tools/release-notes.py` compares `rpm -qa` of the previous and new image for release notes.

`auto-stable.yml` checks for Fedora base changes and carries image candidates built on protected `release/<fedora>` branches through private staging, stable scans and installation validation. Lines without a published stable release fail before preparation and need a manual full release. Publication stops at the `stable` GitHub Environment. The repository owner reviews the approval summary before approving; `release-stable` rechecks that summary before copying the validated digests with `skopeo copy --all --preserve-digests`. See the [stable release runbook](docs/release-strategy.md#stable-release-runbook) for approval, rejection, resumption and recovery.

### Image signatures

Release policy requires signing candidate image digests and verifying them against the expected public key before promotion. Cosign stays on v2 for containers/image compatibility. Signing alone is not approval: branch and channel tags may move only after the required quality, artifact, installation, and trust evidence has been validated. Stable promotion must preserve the approved payload digest; a rebuilt live root has its own identity and evidence.

The core installs `/etc/containers/policy.json`, `/etc/pki/containers/luminusos.pub` and `/etc/containers/registries.d/luminusos.yaml` from `shared/trust/`, so every edition inherits them. The policy requires a `sigstoreSigned` signature for the two LuminusOS repositories; other images keep the Fedora default. The `registries.d` file enables sigstore attachments for those two repositories only. Effective enforcement by `bootc upgrade` and `bootc switch` must be demonstrated on a system installed through Sirius; inspecting this configuration is not a substitute for unsigned-image and incorrect-key rejection tests.

The Sirius `enforce_sigpolicy` stays `false` for installation from the embedded OCI layout. This is distinct from the trust policy for subsequent registry updates. Do not change this setting solely from static inspection: prove offline installation and update enforcement together on an installed VM.

Rotating the key means shipping the new `luminusos.pub` in an image signed with the old key first, then switching the secret.

Local installer tests may override `LOS_WORKSTATION_TARGET_IMAGE`, but release builds should leave it on the registry-published reference so installed systems use `bootc upgrade` from the Luminus OS OCI registry.

```mermaid
flowchart TD
    Installed["installed system"]
    Ref["bootc target image ref"]
    Registry["OCI registry"]
    NewImage["new workstation image"]
    Update["bootc upgrade"]
    Deployment["new deployment"]
    Reboot["reboot"]
    Active["new active deployment"]

    Installed --> Ref --> Registry --> NewImage --> Update --> Deployment --> Reboot --> Active
```

### Hardware feature validation

The workstation image records `SYSEXT_LEVEL` alongside `IMAGE_VERSION` and generates offline discovery metadata from `editions/workstation/features/`. The lab verifies a signed extension against the exact build digest and keeps discovery separate from the stock sysupdate timers. The `dummy` fixture exists to exercise this contract. The pull request lab uses disposable images and signing keys; it does not publish a snapshot or run in a release environment.

### Optional driver updates

The [NVIDIA target workflow](.github/workflows/nvidia-testing-target.yml) verifies the signed Workstation index and freezes the platform manifest, kernel and matching kernel-devel digest. `system-extensions` independently publishes unsigned NVIDIA prereleases. `images` computes the exact release tag from its approved driver version, the platform digest and the recipe and workflow on protected producer `main`. It checks the release commit, run, attestation and payloads before its protected jobs sign modules and publish a revision. The snapd handoff retains its private relay and separate manifest approval.

The [driver roadmap](https://github.com/luminusOS/images/issues/217) keeps OS updates in `bootc`. Workstation uses the optional host feature `nvidia-driver` in place of the separate `component:nvidia` proposed in [#216](https://github.com/luminusOS/images/issues/216). On systemd 262, [updatectl enable](https://www.freedesktop.org/software/systemd/man/262/updatectl.html) selects host features. This lets users run `sudo updatectl enable nvidia-driver --now` and select snapd independently. The host has no OS transfers. Each NVIDIA transfer writes only to the driver store.

Testing images stage signed driver revisions under `/var/lib/luminusos/nvidia/sysupdate/<kernel>/`. A Workstation rebuild can reuse a revision when the kernel release, architecture, Fedora major version, channel and module signing certificate still match. A new driver or packaging fix can use the same Workstation build. The [publication workflow](docs/nvidia-testing-publication.md) retains the older image-specific layout for existing clients.

Both the sysupdate services and the default systemd import keyring use the LuminusOS key. The signed index authenticates the download. At boot the signed binding authenticates the files independently of the current index. The loader checks that the revision, manifest and firmware directory name agree on the driver version. Workstation masks the sysext notification socket so an update cannot replace the userspace libraries under a running kernel module.

The fetch service checks the running and staged kernels, and keeps the rollback deployment's files. A pin can select a retained revision. Boot can try another revision or return to Nouveau until the first NVIDIA module loads. After that point it stops on failure to avoid mixing modules from different revisions.

### Hardware feature commands

[Workstation uses updatectl for optional features](https://github.com/luminusOS/images/issues/219). The public commands are `updatectl features`, `updatectl enable ID --now` and `updatectl disable ID --now`. The Fedora binary and D-Bus service manage the selection. The internal `sysext` worker still verifies the signed release and exact deployment before exposing generic extensions at boot. On upgrade it imports known IDs from the previous selection file only when no administrator override exists.

The [GNOME OS model](https://os.gnome.org/docs/using.html#enable-development-tooling-and-utilities) associates extensions with the OS release. Workstation uses bootc for that release and gives NVIDIA its own version history. Adding an independent snapd or generic transfer to the same host set would prevent sysupdate from finding complete driver revisions.

On systemd 262, `enable --now` requests the current host version and an acquisition, while `disable --now` requests a vacuum. The [sysupdated worker hook](https://github.com/systemd/systemd/blob/v262.2/src/sysupdate/sysupdated.c#L364-L366) waits for the selected services and delegates transfers to systemd-sysupdate. When the driver is absent or disabled and no other host transfers are configured, the worker queries a separate directory with an empty local transfer. On images without the driver, an [implicit disabled feature](https://www.freedesktop.org/software/systemd/man/262/sysupdate.d.html#Features=) keeps the host visible to sysupdated without constraining any transfers added by the administrator. Component jobs retain their own definitions.

The validation VM selects `dummy` through updatectl, verifies the downloaded image against the signed manifest and checks the actual merge, unit and executable after reboot.

### Snapd on testing images

The Fedora 45 x86-64 Workstation build installs a disabled `snapd.feature`, a systemd path unit and the [pinned upstream recipe](https://github.com/luminusOS/system-extensions/tree/b1c7f2de67693085e8dc4a5249a43271a8338d0d/extensions/snapd). The installer verifies each source digest. The small CIL rule preserves the SELinux type of the sysupdate selection file across relabels.

An isolated build stage verifies the SHA-256 digest of the [snapd 2.77.1 source archive without vendored dependencies](https://github.com/canonical/snapd/releases/tag/2.77.1). It applies the [home directory patch](editions/workstation/snapd/var-home.patch) and [module updates](editions/workstation/snapd/client-dependencies.patch). The client uses Proton Mail's maintained OpenPGP implementation because Go retired `golang.org/x/crypto/openpgp`. The build fetches the pinned modules through the Go proxy and fails if `go.mod` or `go.sum` changes.

An unprivileged user runs the `snapenv`, `asserts` and `asserts/assertstest` tests before compiling the client. This lets the assertion storage tests check filesystem permissions. The tests and compiler use the resulting vendor directory with module downloads disabled.

The base image carries the client as a non-executable input and its digest. `/usr/bin/snap` appears only when the extension is active. The client maps [Workstation home directories](README.md#home-directories) at launch, leaving the account database and snapd configuration untouched.

The feature has no host transfer. A snapd version would otherwise constrain the version chosen for the NVIDIA transfers. The selection is read from systemd-sysupdate at boot and when the feature override changes.

The service checks the cached Fedora RPMs by SHA-256. The recipe verifies their RPM signatures with the Fedora 45 key in a temporary RPM database. It derives the extension release from the running OS, measures file contexts under the loaded Fedora policy and builds a labelled SquashFS image in `/run`. Only that image is linked into `/run/extensions`. The cache holds signed inputs across reboots. Each boot builds an image for its own `SYSEXT_LEVEL`.

After the producer verifies the RPM payload against the signed file list, the Workstation adapter checks the original launcher, substitutes the verified local client and drops the old launcher's build ID link. Measurement and assembly use the same adapter. The client path, mode, ownership and measured SELinux label stay the same. Fedora supplies the daemon, `snap-confine` and the policy unchanged. The RPM inventory describes the inputs; the resulting extension has its own digest.

On disable, system and user socket activation are blocked before services stop. The worker checks sessions, processes and snap mounts before removing its own link. It retains the policy on failed withdrawal. This path does not admit remote candidate archives or grant signing or publication rights.

## Consistency Rules

When changing this repository, keep these points aligned:

- `Justfile`, `README.md`, `ARCHITECTURE.md`, and `AGENTS.md` must agree on active commands and supported editions.
- `disk.yaml` must keep root, `/var` and home on one Btrfs `root` subvolume with `/boot` ext4 (image-builder compatibility) and describe the same storage layout as the Sirius repart templates; image-builder takes the filesystem from `disk.yaml`, not from `--bootc-default-fs`.
- Live-only files belong under `editions/workstation/files/installer/`; the normal workstation Containerfile may consume only `files/system/` and shared branding assets.
- Changes to `live-installer` must consider the Wayland session file, GNOME session file, GNOME Shell mode JSON, systemd user drop-in, and Aurora Shell metadata.
- If the install flow changes, update `/etc/sirius/distro.toml` / `sirius.toml` and this document.

## Operational Commands

```bash
just build core
just build workstation
just package workstation
just package workstation iso
just package workstation qcow2
just qemu iso
just qemu install
just qemu run
```

Useful live ISO commands:

```bash
hostname
grep image /etc/sirius/distro.toml
sudo podman images
sudo cat /tmp/sirius-install-*.log
journalctl -b -u gdm
journalctl -b --user -u luminusos-sirius.service
journalctl -b --user /usr/bin/gnome-shell
```

Useful installed-system commands:

```bash
hostname
bootc status
test ! -e /usr/bin/sirius
test ! -e /usr/share/wayland-sessions/live-installer.desktop
test ! -e /etc/sirius/distro.toml
```

## Known Constraints

- The live ISO itself is not a bootc deployment; `bootc status` is expected after installation.
- Sirius is installed only in the ISO live root, not in the installed workstation payload.
- The `live-installer` session depends on a custom GNOME Shell mode; extensions used there must declare support for that mode.
- Sirius requires at least 2 GiB usable RAM for the live session. Local QEMU defaults to 4 GiB and CI allocates 6 GiB for reliable smoke tests; the OCI payload itself streams to disk without a large `/var/tmp` staging copy.
- The direct qcow2 test path does not exercise the Sirius UI.
