# Fedora 45 testing, Go standard library, 2026-12-20

The [core scan](https://github.com/luminusOS/images/actions/runs/50673963372/job/156382259715)
at `5e54d3bb2ca8ff0992eaf83faf1b4c268a2e2bb1` reported CVE-2026-97044,
CVE-2026-97047, CVE-2026-97048 and CVE-2026-97050 on each of the five
executables below. Grype 0.101.1 rated all four High and identified
[Go 1.27.5](https://go.dev/doc/devel/release#go1.27.minor) as the fixed
release for the 1.27 series. The binaries embed `go1.27.4-X:nodwarf5`.

| Fedora 45 RPM | Executables | Exposure |
|---|---|---|
| `podman-5:6.2.1-1.fc45.x86_64` | `/usr/bin/podman`, `/usr/libexec/podman/quadlet`, `/usr/libexec/podman/rootlessport` | Podman runs on demand. Quadlet processes local units at boot and login. Rootless containers can use rootlessport to publish ports. |
| `skopeo-1:1.25.1-2.fc45.x86_64` | `/usr/bin/skopeo` | Image operations can process remote registry data. |
| `toolbox-0.4-1.fc45.x86_64` | `/usr/bin/toolbox` | Users invoke Toolbox to manage development containers. |

The Fedora 45 release and updates repositories had no newer builds of
these RPMs on 2026-12-20. Updating the compiler leaves the embedded code
in place. Reachability of each affected code path remains unverified.

The scan stopped at core. The [Workstation inventory](https://github.com/luminusOS/images/actions/runs/50073010371)
and the [installer inventory](https://github.com/luminusOS/images/actions/runs/48661852676)
from earlier testing builds identify the same five OSTree objects, SHA-256
hashes and embedded versions through SPDX `evident-by` relationships.
Local files with identical hashes confirmed the paths and RPM owners.
Each policy binds the four advisories to those exact binaries in its own scope.

| Evidence from `candidate-scans` | SHA-256 |
|---|---|
| `50673963372/core/vulnerabilities.json` | `df3874d6dd5ae3dbb8e59f6890881dab1bfd242f113f5ec323b02d9bcf65ccdf` |
| `50673963372/core/sbom.spdx.json` | `3d9279fd3ca559ed0babf1a106e0c5bceca28a9b10e766e81776b57582423b0f` |
| `50073010371/workstation/sbom.spdx.json` | `60aa4a306f4969008b6e2f299b7781124e15c7d51755dd0565d67b144c07b31c` |
| `48661852676/installer/sbom.spdx.json` | `ca7d62552a4f02275a6912828e3b824b26c06f8d9355e54c0c4545be6cd7683d` |

The 30-day window requested by @leandromqrs starts at 2026-12-20T00:00:00Z
and expires at 2027-01-19T00:00:00Z. It covers Fedora 45 testing only.
Remove the records when rebuilt packages clear the four findings. The
existing exceptions keep their original deadlines. Stable requires separate review.
