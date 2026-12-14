## Reassessment — 2026-12-14 (testing only)

Maintainer @leandromqrs approved the scoped 30-day renewal and the new findings below. Acceptance expires 2027-01-13T00:00:00Z; this is not stable approval.
Source commit `fa5506f2fb192997c47ae0ce5465fef6cea6efbc`, Fedora bootc `registry.fedoraproject.org/fedora-bootc@sha256:ef0ad199732856bdd634bcca5e41ef3ae44ce796fba6a64359813ab4338746b2`; image manifest `sha256:057ddaca1319f09b471641a2b2bba6115e00e0c02ffe60ddb06255d762d1ec22`.
Local offline scan used Syft 1.34.2 and Grype 0.101.1 with database built 2026-12-14T06:33:18Z. Database archive SHA-256 `934b2a8d3c38fa469767447e401aecb5860e99f94863c8513a009cea21f63bb1`.
Of 165 prior entries, 120 matched the production evaluator and 45 were removed because no exact match was observed; that does not prove remediation. 11 new matches were accepted.
Workstation and installer scans excluded `/var/lib/flatpak/**` under the separately accepted risk; they do not establish Flatpak coverage.
All new findings were Unknown in Grype. GO-2026-7051 concerns excessive CPU from long Unicode hostnames; GO-2026-7052 concerns CPU exhaustion from HTTP trailers supplied by a malicious backend; GO-2026-7077 concerns authenticated SFTP server denial of service and is rated Low by its maintainer. Exploitability in these binaries is unverified. The upstream fixes are x/net v0.64.0 and sftp v1.13.13. Fedora package pages listed the same RPM versions as the scans; Koji/Bodhi access was blocked, so pending builds or backports remain unverified.
For OSTree objects the evaluator checks the object hash, not RPM ownership or logical path; these identities are carried forward from earlier reviewed records. go-l2tp RPM ownership is supported by SPDX CONTAINS relationships.

| Advisory | Module | Version | Binary | RPM | SHA-256 |
|---|---|---|---|---|---|
| GO-2026-7051 | golang.org/x/net | v0.15.0 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 52cc6bc81a7a8d6dc1c03a6bd296af1f7c50d58618ad5bbb14e468a0bb7e4776 |
| GO-2026-7051 | golang.org/x/net | v0.15.0 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 4c74f29bdafc256a8ac2cac124a9b49ff229296baef69a0deb2dcddc92ddabe2 |
| GO-2026-7051 | golang.org/x/net | v0.15.0 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | e0c0ddbd63bfe1ce3a8a331343027b52c4c093c43ca75e11ce364c45e97c30b2 |
| GO-2026-7051 | golang.org/x/net | v0.60.0 | /usr/bin/skopeo | skopeo-1:1.25.1-2.fc45.x86_64 | 0e6ca9bfd1fb368914e1a02f39f9c2a698c5c0d8b2dc37a7953113d27ef633f0 |
| GO-2026-7051 | golang.org/x/net | v0.61.0 | /usr/bin/podman | podman-5:6.2.1-1.fc45.x86_64 | 5e7724e263bb3523fec5d78495ea43eb9ca36d5b6e79a55981ddc09425f5572a |
| GO-2026-7052 | golang.org/x/net | v0.15.0 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | e0c0ddbd63bfe1ce3a8a331343027b52c4c093c43ca75e11ce364c45e97c30b2 |
| GO-2026-7052 | golang.org/x/net | v0.15.0 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 52cc6bc81a7a8d6dc1c03a6bd296af1f7c50d58618ad5bbb14e468a0bb7e4776 |
| GO-2026-7052 | golang.org/x/net | v0.15.0 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 4c74f29bdafc256a8ac2cac124a9b49ff229296baef69a0deb2dcddc92ddabe2 |
| GO-2026-7052 | golang.org/x/net | v0.60.0 | /usr/bin/skopeo | skopeo-1:1.25.1-2.fc45.x86_64 | 0e6ca9bfd1fb368914e1a02f39f9c2a698c5c0d8b2dc37a7953113d27ef633f0 |
| GO-2026-7052 | golang.org/x/net | v0.61.0 | /usr/bin/podman | podman-5:6.2.1-1.fc45.x86_64 | 5e7724e263bb3523fec5d78495ea43eb9ca36d5b6e79a55981ddc09425f5572a |
| GO-2026-7077 | github.com/pkg/sftp | v1.13.11 | /usr/bin/podman | podman-5:6.2.1-1.fc45.x86_64 | 5e7724e263bb3523fec5d78495ea43eb9ca36d5b6e79a55981ddc09425f5572a |

The following is historical triage from the previous review; its dates, images and findings are not the current scan.

# Triage: workstation workstation_payload, testing, Fedora 45

Base image: quay.io/fedora/fedora-bootc:45 sha256:d70fb477a35612f651fcfa397f41e2945514374d3fdaaa64b0e75a3ca1da2bbc. Reviewed 2026-11-16 by leandromqrs.
Binary paths and owning RPMs were resolved in the cosign-verified candidate image
with `find /usr -samefile <ostree object>` and `rpm -qf`; hashes are the SBOM SHA-256.
Fedora status from Bodhi on 2026-11-16.

## Default exposure (checked in the verified image with rpm, systemctl and getcap)

- `/usr/bin/podman`: CLI run on user invocation; podman.socket, podman.service and the other podman units are disabled system-wide and for users.
- `/usr/libexec/podman/rootlessport`: helper started only by a rootless podman container with published ports; podman units are disabled.
- `/usr/libexec/podman/quadlet`: DEFAULT-EXPOSED: runs at every boot and user login as podman-system-generator/podman-user-generator, parsing local quadlet unit files (no network input).
- `/usr/bin/skopeo`: CLI run on user invocation; the RPM ships no systemd units.
- `/usr/bin/toolbox`: CLI run on user invocation; the RPM ships no systemd units.
- `/usr/bin/kl2tpd`: go-l2tp ships no systemd units; required only by NetworkManager-l2tp-1.52.6-1.fc45 and started only when a user activates an L2TP VPN.
- `/usr/bin/kpppoed`: go-l2tp ships no systemd units; required only by NetworkManager-l2tp-1.52.6-1.fc45 and not started by default.
- `/usr/bin/ql2tpd`: go-l2tp ships no systemd units; required only by NetworkManager-l2tp-1.52.6-1.fc45 and not started by default.
- `/usr/lib/modules/7.3.3-300.fc45.x86_64/vmlinuz`: running kernel of every installed system.
- No flagged binary has a setuid bit or file capabilities.
- Kernel matches come from NVD CPE `linux_kernel` entries with no usable version bound
  (16 with version `-`, CVE-2020-27815 fixed in 5.10.4, CVE-2021-20194 from 5.2);
  applicability to 7.3.3 was not verified and blocks stable.
- These exceptions are scoped to the testing channel and expire on 2026-12-16T00:00:00Z.

| Advisory | Severity | Package | Version | Binary | RPM | Fixed upstream |
|---|---|---|---|---|---|---|
| CVE-2016-3699 | High | linux-kernel | 7.3.3-300.fc45.x86_64 | /usr/lib/modules/7.3.3-300.fc45.x86_64/vmlinuz | kernel-core-7.3.3-300.fc45.x86_64 | unknown |
| CVE-2017-6264 | High | linux-kernel | 7.3.3-300.fc45.x86_64 | /usr/lib/modules/7.3.3-300.fc45.x86_64/vmlinuz | kernel-core-7.3.3-300.fc45.x86_64 | unknown |
| CVE-2018-10902 | High | linux-kernel | 7.3.3-300.fc45.x86_64 | /usr/lib/modules/7.3.3-300.fc45.x86_64/vmlinuz | kernel-core-7.3.3-300.fc45.x86_64 | unknown |
| CVE-2018-14625 | High | linux-kernel | 7.3.3-300.fc45.x86_64 | /usr/lib/modules/7.3.3-300.fc45.x86_64/vmlinuz | kernel-core-7.3.3-300.fc45.x86_64 | unknown |
| CVE-2019-14899 | High | linux-kernel | 7.3.3-300.fc45.x86_64 | /usr/lib/modules/7.3.3-300.fc45.x86_64/vmlinuz | kernel-core-7.3.3-300.fc45.x86_64 | unknown |
| CVE-2020-16119 | High | linux-kernel | 7.3.3-300.fc45.x86_64 | /usr/lib/modules/7.3.3-300.fc45.x86_64/vmlinuz | kernel-core-7.3.3-300.fc45.x86_64 | unknown |
| CVE-2020-1749 | High | linux-kernel | 7.3.3-300.fc45.x86_64 | /usr/lib/modules/7.3.3-300.fc45.x86_64/vmlinuz | kernel-core-7.3.3-300.fc45.x86_64 | unknown |
| CVE-2020-27815 | High | linux-kernel | 7.3.3-300.fc45.x86_64 | /usr/lib/modules/7.3.3-300.fc45.x86_64/vmlinuz | kernel-core-7.3.3-300.fc45.x86_64 | 4.9.249, 4.14.213, 4.19.164, 5.4.86, 5.10.4 |
| CVE-2021-20194 | High | linux-kernel | 7.3.3-300.fc45.x86_64 | /usr/lib/modules/7.3.3-300.fc45.x86_64/vmlinuz | kernel-core-7.3.3-300.fc45.x86_64 | unknown |
| CVE-2021-3864 | High | linux-kernel | 7.3.3-300.fc45.x86_64 | /usr/lib/modules/7.3.3-300.fc45.x86_64/vmlinuz | kernel-core-7.3.3-300.fc45.x86_64 | unknown |
| CVE-2022-0400 | High | linux-kernel | 7.3.3-300.fc45.x86_64 | /usr/lib/modules/7.3.3-300.fc45.x86_64/vmlinuz | kernel-core-7.3.3-300.fc45.x86_64 | unknown |
| CVE-2022-1247 | High | linux-kernel | 7.3.3-300.fc45.x86_64 | /usr/lib/modules/7.3.3-300.fc45.x86_64/vmlinuz | kernel-core-7.3.3-300.fc45.x86_64 | unknown |
| CVE-2022-3636 | High | linux-kernel | 7.3.3-300.fc45.x86_64 | /usr/lib/modules/7.3.3-300.fc45.x86_64/vmlinuz | kernel-core-7.3.3-300.fc45.x86_64 | unknown |
| CVE-2023-3640 | High | linux-kernel | 7.3.3-300.fc45.x86_64 | /usr/lib/modules/7.3.3-300.fc45.x86_64/vmlinuz | kernel-core-7.3.3-300.fc45.x86_64 | unknown |
| CVE-2023-39179 | High | linux-kernel | 7.3.3-300.fc45.x86_64 | /usr/lib/modules/7.3.3-300.fc45.x86_64/vmlinuz | kernel-core-7.3.3-300.fc45.x86_64 | unknown |
| CVE-2023-39180 | High | linux-kernel | 7.3.3-300.fc45.x86_64 | /usr/lib/modules/7.3.3-300.fc45.x86_64/vmlinuz | kernel-core-7.3.3-300.fc45.x86_64 | unknown |
| CVE-2023-6535 | High | linux-kernel | 7.3.3-300.fc45.x86_64 | /usr/lib/modules/7.3.3-300.fc45.x86_64/vmlinuz | kernel-core-7.3.3-300.fc45.x86_64 | unknown |
| CVE-2023-6610 | High | linux-kernel | 7.3.3-300.fc45.x86_64 | /usr/lib/modules/7.3.3-300.fc45.x86_64/vmlinuz | kernel-core-7.3.3-300.fc45.x86_64 | unknown |
| CVE-2026-56866 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-56866 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/rootlessport | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-56866 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/quadlet | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-56866 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-56866 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/toolbox | toolbox-0.3-7.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-56866 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-56866 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-56866 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78659 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78659 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/rootlessport | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78659 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/quadlet | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78659 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78659 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/toolbox | toolbox-0.3-7.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78659 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78659 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78659 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78660 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78660 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/rootlessport | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78660 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/quadlet | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78660 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78660 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/toolbox | toolbox-0.3-7.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78660 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78660 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78660 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78663 | Critical | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78663 | Critical | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/rootlessport | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78663 | Critical | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/quadlet | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78663 | Critical | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78663 | Critical | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/toolbox | toolbox-0.3-7.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78663 | Critical | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78663 | Critical | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78663 | Critical | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78667 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78667 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/rootlessport | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78667 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/quadlet | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78667 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78667 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/toolbox | toolbox-0.3-7.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78667 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78667 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78667 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78669 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78669 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/rootlessport | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78669 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/quadlet | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78669 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78669 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/toolbox | toolbox-0.3-7.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78669 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78669 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-78669 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94439 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94439 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/rootlessport | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94439 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/quadlet | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94439 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94439 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/toolbox | toolbox-0.3-7.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94439 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94439 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94439 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94440 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94440 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/rootlessport | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94440 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/quadlet | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94440 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94440 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/toolbox | toolbox-0.3-7.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94440 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94440 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94440 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94444 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94444 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/rootlessport | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94444 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/quadlet | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94444 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94444 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/toolbox | toolbox-0.3-7.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94444 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94444 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94444 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94447 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94447 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/rootlessport | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94447 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/quadlet | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94447 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94447 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/toolbox | toolbox-0.3-7.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94447 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94447 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-94447 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-97031 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-97031 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/rootlessport | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-97031 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/quadlet | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-97031 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-97031 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/toolbox | toolbox-0.3-7.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-97031 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-97031 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-97031 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-97032 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-97032 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/rootlessport | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-97032 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/libexec/podman/quadlet | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-97032 | High | stdlib | go1.27.1-X:nodwarf5 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-97032 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/toolbox | toolbox-0.3-7.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-97032 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-97032 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| CVE-2026-97032 | High | stdlib | go1.27rc2-X:nodwarf5 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 1.26.9, 1.27.2 |
| GHSA-2v4p-qf9q-27wj | High | google.golang.org/grpc | v1.82.0 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 1.82.2 |
| GHSA-2v4p-qf9q-27wj | High | google.golang.org/grpc | v1.82.1 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 1.82.2 |
| GHSA-4374-p667-p6c8 | High | golang.org/x/net | v0.15.0 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 0.17.0 |
| GHSA-4374-p667-p6c8 | High | golang.org/x/net | v0.15.0 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 0.17.0 |
| GHSA-4374-p667-p6c8 | High | golang.org/x/net | v0.15.0 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 0.17.0 |
| GHSA-4hq8-gpf5-8p68 | High | go.podman.io/podman/v6 | v6.0.0-20260929000000-b3b4b2d4f590+dirty | /usr/libexec/podman/rootlessport | podman-5:6.1.3-1.fc45.x86_64 | 6.0.0 |
| GHSA-4hq8-gpf5-8p68 | High | go.podman.io/podman/v6 | v6.0.0-20260929000000-b3b4b2d4f590+dirty | /usr/libexec/podman/quadlet | podman-5:6.1.3-1.fc45.x86_64 | 6.0.0 |
| GHSA-4hq8-gpf5-8p68 | High | go.podman.io/podman/v6 | v6.0.0-20260929000000-b3b4b2d4f590+dirty | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 6.0.0 |
| GHSA-hrxh-6v49-42gf | High | google.golang.org/grpc | v1.82.0 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 1.82.1 |
| GHSA-mgcc-cww5-fp2q | High | github.com/go-jose/go-jose/v4 | v4.1.4 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 4.1.6 |
| GHSA-mgcc-cww5-fp2q | High | github.com/go-jose/go-jose/v4 | v4.1.4 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 4.1.6 |
| GHSA-vp52-pcj8-j9qc | High | google.golang.org/grpc | v1.82.0 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 1.83.1 |
| GHSA-vp52-pcj8-j9qc | High | google.golang.org/grpc | v1.82.1 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 1.83.1 |
| GO-2026-4918 | High | golang.org/x/net | v0.15.0 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 0.53.0 |
| GO-2026-4918 | High | golang.org/x/net | v0.15.0 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 0.53.0 |
| GO-2026-4918 | High | golang.org/x/net | v0.15.0 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 0.53.0 |
| GO-2026-5026 | High | golang.org/x/net | v0.15.0 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 0.55.0 |
| GO-2026-5026 | High | golang.org/x/net | v0.15.0 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 0.55.0 |
| GO-2026-5026 | High | golang.org/x/net | v0.15.0 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 0.55.0 |
| GO-2026-5932 | Unknown | golang.org/x/crypto | v0.54.0 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 0.58.1-0.20261009181718-2f1f834330b2 |
| GO-2026-5932 | Unknown | golang.org/x/crypto | v0.56.0 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 0.58.1-0.20261009181718-2f1f834330b2 |
| GO-2026-5942 | High | golang.org/x/net | v0.15.0 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 0.56.0 |
| GO-2026-5942 | High | golang.org/x/net | v0.15.0 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 0.56.0 |
| GO-2026-5942 | High | golang.org/x/net | v0.15.0 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 0.56.0 |
| GO-2026-5970 | High | golang.org/x/text | v0.21.0 | /usr/bin/toolbox | toolbox-0.3-7.fc45.x86_64 | 0.39.0 |
| GO-2026-6179 | High | golang.org/x/mod | v0.20.0 | /usr/bin/toolbox | toolbox-0.3-7.fc45.x86_64 | 0.40.0 |
| GO-2026-6179 | High | golang.org/x/mod | v0.38.0 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 0.40.0 |
| GO-2026-6180 | High | golang.org/x/mod | v0.20.0 | /usr/bin/toolbox | toolbox-0.3-7.fc45.x86_64 | 0.40.0 |
| GO-2026-6180 | High | golang.org/x/mod | v0.38.0 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 0.40.0 |
| GO-2026-6303 | High | golang.org/x/crypto | v0.54.0 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 0.55.0 |
| GO-2026-6354 | High | golang.org/x/crypto | v0.54.0 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 0.56.0 |
| GO-2026-6355 | High | golang.org/x/crypto | v0.54.0 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 0.56.0 |
| GO-2026-6603 | High | golang.org/x/net | v0.15.0 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 0.60.0 |
| GO-2026-6603 | High | golang.org/x/net | v0.15.0 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 0.60.0 |
| GO-2026-6603 | High | golang.org/x/net | v0.15.0 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 0.60.0 |
| GO-2026-6603 | High | golang.org/x/net | v0.56.0 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 0.60.0 |
| GO-2026-6603 | High | golang.org/x/net | v0.57.0 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 0.60.0 |
| GO-2026-6610 | High | golang.org/x/net | v0.15.0 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 0.60.0 |
| GO-2026-6610 | High | golang.org/x/net | v0.15.0 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 0.60.0 |
| GO-2026-6610 | High | golang.org/x/net | v0.15.0 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 0.60.0 |
| GO-2026-6610 | High | golang.org/x/net | v0.56.0 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 0.60.0 |
| GO-2026-6610 | High | golang.org/x/net | v0.57.0 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 0.60.0 |
| GO-2026-6611 | High | golang.org/x/net | v0.15.0 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 0.60.0 |
| GO-2026-6611 | High | golang.org/x/net | v0.15.0 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 0.60.0 |
| GO-2026-6611 | High | golang.org/x/net | v0.15.0 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 0.60.0 |
| GO-2026-6611 | High | golang.org/x/net | v0.56.0 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 0.60.0 |
| GO-2026-6611 | High | golang.org/x/net | v0.57.0 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 0.60.0 |
| GO-2026-6612 | Critical | golang.org/x/net | v0.15.0 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 0.60.0 |
| GO-2026-6612 | Critical | golang.org/x/net | v0.15.0 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 0.60.0 |
| GO-2026-6612 | Critical | golang.org/x/net | v0.15.0 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 0.60.0 |
| GO-2026-6612 | Critical | golang.org/x/net | v0.56.0 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 0.60.0 |
| GO-2026-6612 | Critical | golang.org/x/net | v0.57.0 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 0.60.0 |
| GO-2026-6617 | High | golang.org/x/net | v0.15.0 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 0.60.0 |
| GO-2026-6617 | High | golang.org/x/net | v0.15.0 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 0.60.0 |
| GO-2026-6617 | High | golang.org/x/net | v0.15.0 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 0.60.0 |
| GO-2026-6617 | High | golang.org/x/net | v0.56.0 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 0.60.0 |
| GO-2026-6617 | High | golang.org/x/net | v0.57.0 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 0.60.0 |
| GO-2026-6629 | High | golang.org/x/text | v0.21.0 | /usr/bin/toolbox | toolbox-0.3-7.fc45.x86_64 | 0.41.0 |
| GO-2026-6629 | High | golang.org/x/text | v0.40.0 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 0.41.0 |
| GO-2026-6860 | High | golang.org/x/net | v0.15.0 | /usr/bin/kl2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 0.62.0 |
| GO-2026-6860 | High | golang.org/x/net | v0.15.0 | /usr/bin/kpppoed | go-l2tp-0.1.8-5.fc45.x86_64 | 0.62.0 |
| GO-2026-6860 | High | golang.org/x/net | v0.15.0 | /usr/bin/ql2tpd | go-l2tp-0.1.8-5.fc45.x86_64 | 0.62.0 |
| GO-2026-6860 | High | golang.org/x/net | v0.56.0 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 0.62.0 |
| GO-2026-6860 | High | golang.org/x/net | v0.57.0 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 0.62.0 |
| GO-2026-6865 | High | github.com/klauspost/compress | v1.19.1 | /usr/bin/skopeo | skopeo-1:1.24.1-1.fc45.x86_64 | 1.20.2 |
| GO-2026-6865 | High | github.com/klauspost/compress | v1.19.1 | /usr/bin/podman | podman-5:6.1.3-1.fc45.x86_64 | 1.20.2 |

## Scope change 2026-11-17: every Fedora 45 kernel

The Fedora kernel moved from 7.3.3-300 to 7.3.4-300 and the 18 kernel
entries above, bound to the exact 7.3.3 vmlinuz, stopped matching
(Auto Testing run 44090899344 found the same 18 advisories on
7.3.4-300.fc45.x86_64). The owner, leandromqrs, decided to accept these
18 kernel advisories for any Fedora 45 kernel the testing channel ships,
so kernel updates do not stop testing releases. The entries now use
component type `linux_kernel_any` with package version `any` and no
binary identity. The original triage above still applies: applicability
was not verified for any kernel version, and stable still requires
per-CVE verification.

## 2026-11-19: Go stdlib 1.27.4 fixes

Candidate 44520540433 stopped at the core gate. For the workstation payload,
Grype 0.101.1 rescanned the workstation SPDX SBOM from
[full candidate 44376008169](https://github.com/luminusOS/images/actions/runs/44376008169)
with the checksum-verified database from 44520540433. The SPDX `evident-by`
relationships link each stdlib match to its file. File checksums and RPM
identities match the previously reviewed binaries in this policy.

Each of the seven binaries below matched all eight High stdlib advisories:
CVE-2026-97033, CVE-2026-97034, CVE-2026-97035, CVE-2026-97036,
CVE-2026-97037, CVE-2026-97038, CVE-2026-97039 and CVE-2026-97043.
Grype lists fixes in Go 1.26.11 and 1.27.4. Bodhi showed
`golang-1.27.4-2.fc45` stable since 2026-11-14, but as of 2026-11-19
Podman and Toolbox had not been rebuilt with it. The scanned go-l2tp
binaries also still embed Go 1.27rc2.

| Binary | RPM | Default exposure from prior package review |
|---|---|---|
| `/usr/bin/podman` | `podman-5:6.2.0-1.fc45.x86_64` | CLI on invocation; shipped `podman.service` and `podman.socket` are disabled system-wide and for users. |
| `/usr/libexec/podman/quadlet` | `podman-5:6.2.0-1.fc45.x86_64` | System and user generators parse local Quadlet files at boot and login, even with the Podman units disabled. |
| `/usr/libexec/podman/rootlessport` | `podman-5:6.2.0-1.fc45.x86_64` | Helper for rootless containers with published ports; no standalone systemd service. |
| `/usr/bin/toolbox` | `toolbox-0.3-7.fc45.x86_64` | CLI on invocation; the RPM ships no systemd units. |
| `/usr/bin/kl2tpd` | `go-l2tp-0.1.8-5.fc45.x86_64` | Started on L2TP VPN activation through NetworkManager-l2tp; go-l2tp ships no systemd units. |
| `/usr/bin/kpppoed`, `/usr/bin/ql2tpd` | `go-l2tp-0.1.8-5.fc45.x86_64` | Not started by default; go-l2tp ships no systemd units. |

The prior package review found no setuid bits or file capabilities on these
binaries. Default exposure does not establish per-CVE non-applicability.
`leandromqrs` accepted the risk on 2026-11-19 for Fedora 45 testing only,
until 2026-12-16T00:00:00Z. Stable still requires separate per-CVE review.
