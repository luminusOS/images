# Fedora 45 testing, go-l2tp, 2026-12-20

The [core scan](https://github.com/luminusOS/images/actions/runs/50673963372/job/156382259715)
stopped before the Workstation scan. To check the same four advisories,
we used the three `stdlib` entries for `go1.27rc2-X:nodwarf5` in each
archived SPDX inventory below. Grype 0.101.1 ran offline with the core
database built on 2026-12-20 at 06:18:31 UTC. Its archive SHA-256 was
`62f8dda9990be848d4a7898a1211bda0ec619322c5354802ef4ee1108de4f1a4`.

| Inventory | SHA-256 of `sbom.spdx.json` |
|---|---|
| [Workstation](https://github.com/luminusOS/images/actions/runs/50073010371) | `60aa4a306f4969008b6e2f299b7781124e15c7d51755dd0565d67b144c07b31c` |
| [Installer](https://github.com/luminusOS/images/actions/runs/48661852676) | `ca7d62552a4f02275a6912828e3b824b26c06f8d9355e54c0c4545be6cd7683d` |

Grype matched CVE-2026-97044, CVE-2026-97047, CVE-2026-97048 and
CVE-2026-97050 at High severity on each binary in both inventories.
The SPDX package IDs link the matches to files through `evident-by`.
The original reports confirm the file paths. SPDX `CONTAINS` and the
SHA-256 checks identify the same `go-l2tp-0.1.8-5.fc45.x86_64` build.

| Binary | SHA-256 |
|---|---|
| `/usr/bin/kl2tpd` | `4c74f29bdafc256a8ac2cac124a9b49ff229296baef69a0deb2dcddc92ddabe2` |
| `/usr/bin/kpppoed` | `52cc6bc81a7a8d6dc1c03a6bd296af1f7c50d58618ad5bbb14e468a0bb7e4776` |
| `/usr/bin/ql2tpd` | `e0c0ddbd63bfe1ce3a8a331343027b52c4c093c43ca75e11ce364c45e97c30b2` |

NetworkManager can start `kl2tpd` for an L2TP VPN. The other two tools
do not start by default. Reachability of the affected code remains
unverified. The [Fedora 45 repositories](https://packages.fedoraproject.org/pkgs/go-l2tp/go-l2tp/)
offered no newer build on 2026-12-20. Recheck these records when Fedora
rebuilds the package with [Go 1.27.5](https://go.dev/doc/devel/release#go1.27.minor)
or later and remove them when the findings clear.

At @leandromqrs's request, the window runs from 2026-12-20T00:00:00Z
until 2027-01-19T00:00:00Z for the testing Workstation payload and live
installer only. Core and stable remain outside this decision.
