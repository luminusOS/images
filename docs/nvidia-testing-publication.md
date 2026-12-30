# NVIDIA testing publication

The testing driver is published twice in `luminus-downloads`. Testing images
built before the driver moved to `updatectl` read
`sysext/testing/nvidia/<version>/<kernel>/<image digest>/`. Later images read
the `systemd-sysupdate` layout, keyed by kernel and module signing certificate:

```text
sysupdate/testing/nvidia/<kernel>/x86-64/<cert prefix>/
  SHA256SUMS          signed index, carries BEST-BEFORE-<date>
  SHA256SUMS.gpg
  rev_<driver>-<n>/   immutable
```

`systemd-sysupdate` decompresses what it downloads, so the layout serves
`early.cpio.gz` and `source-and-notices.tar.gz` inside a second, store-only gzip
layer. Removing that layer gives back the bytes the binding signs. Revisions
published without it cannot be verified by a host; publishing a new revision
replaces them.

## Request a driver for a Workstation image

Before enabling cross-repository builds, install a private `luminusOS` GitHub
App on `system-extensions` only. Grant Actions write and Contents read. Actions
write covers other workflows on that repository too. Restrict the app's
[workload federation policy](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/creating-a-workload-federation-policy-for-a-github-app)
to `luminusOS/images` (ID `1118572971`), `workflow_dispatch`, and
`.github/workflows/nvidia-testing-candidate.yml` on `refs/heads/main`.
Require `runner_environment=github-hosted` and the repository's exact
branch `sub` claim. Exclude environment subjects so staging cannot act as
the app. Both request and verification jobs can authenticate as the app;
the verification step requests a read-only token. Protect changes to the
workflow and its scripts. Check that other workflows, environments, forks,
PRs, and branches cannot obtain a token. Set
`EXTENSIONS_APP_CLIENT_ID` in the `images` Actions variables. Keep the app
private key out of both repositories.

1. Run [NVIDIA testing target](../.github/workflows/nvidia-testing-target.yml)
   on protected `main`. Set `workstation_ref` to the signed Workstation
   OCI index by digest. Leave `driver=target-only` for a standalone target
   or a snapd admission.
2. Choose `driver=verify` to rehearse the NVIDIA handoff. Follow the run
   links in the dispatch logs. `system-extensions` builds and tests the
   driver and retains a **public** candidate and its attestation for seven
   days. The `verify` job checks the selected producer commit, exact run
   and attempt, ZIP digest, attestation, manifest, target, and payloads.
   Confirm that `sign-modules`, `stage-snapshot`, and `publish` are skipped.
3. To request a release, choose `driver=publish`. Review the separate
   `testing-nvidia-module-signing`, `testing-feature-staging`, and
   `testing-publish` requests. A one-day copy of the verified public archive
   lets the signer check the digest without access to the GitHub App or the
   private relay. The publisher receives the staged bundle key and SHA-256
   directly from the staging job.
4. Check the linked **Publish testing feature** run and its signed receipt.
   A successful dispatch only confirms that GitHub accepted the request.

To reuse a target from `driver=verify` or `driver=publish`, run
[NVIDIA Testing Candidate](../.github/workflows/nvidia-testing-candidate.yml)
with its successful run ID, attempt, and authenticated `linux/amd64` platform
manifest digest. The target and candidate must use the same `images` commit.
If `main` advanced, make a fresh target from the same signed index. Leave
`mode=verify` for a rehearsal. `mode=publish` requests a fresh tested build
and the protected release jobs. Only the `nvidia-target` artifact records a
successful certificate comparison. A `target-only` run keeps the generic
`testing-feature-target` artifact and cannot authorize a driver build.

If dispatch fails or times out, inspect the destination runs before starting
another request. Retry a failed verification job to check the same producer
run. A rerun of the producer changes its attempt and requires a fresh request.
If staging failed, retry failed jobs while the archive is available. Only the
attempt that staged a bundle can dispatch its publication. If the publication
request failed and GitHub has no matching run, use the staging summary to
dispatch the publisher with the same bundle. See [Revisions](#revisions)
before building a replacement.

## Selecting a testing feature

[Publish testing feature](../.github/workflows/nvidia-testing-publish.yml) keeps
the original workflow filename. Existing NVIDIA dispatches use the default
`feature_id=nvidia-driver` and leave `admission_id` empty. The bundle key and
SHA-256 are required in this mode. The selector checks the bundle identity
before requesting the `testing-publish` environment. The signed receipt
records the feature ID.

### Preview an approved admission

The preview checks whether a private producer archive matches an independently
approved Workstation image and kernel target. It ends after verification.
It cannot sign a module, upload a public object or authorize a later release.

1. Use the isolated [image candidate](../.github/workflows/testing-feature-candidate.yml)
   and [target](../.github/workflows/nvidia-testing-target.yml) workflows on
   `main`. Keep the run ID and attempt for each. The image workflow saves
   `candidate.json`, `candidate.json.sig` and `candidate.bundle` together in
   `testing-feature-attestation-<run_id>-<attempt>`. Admission reads these
   three files without downloading the scan reports in the full candidate.
   If the artifact lacks any of them, start a new image run. The target
   workflow retains `target.json` and its bundle. The preview reads the OCI
   metadata directly from GHCR.
2. Check the producer identity and file list in the [feature policy](../.github/scripts/workflow/testing_feature_policy.py).
   An admission pins the image, target and producer attempts independently.
   Only reviewed entries in `ADMISSIONS` can run. For snapd, use the
   [feature handoff](https://github.com/luminusOS/system-extensions/blob/main/.github/workflows/feature-handoff.yml)
   with the exact target JSON and the [private envelope relay](../services/hardware-relay/README.md#object-layout).
   Record the commit, run ID and attempt of a successful private upload.
   A dry run creates no relay objects.
3. The `testing-feature-admission` environment needs `NVIDIA_RELAY_R2_ENDPOINT`
   and the read-only `FEATURE_RELAY_READ_ACCESS_KEY_ID` and
   `FEATURE_RELAY_READ_SECRET_ACCESS_KEY` for the private relay bucket.
   Keep signing keys and public bucket credentials outside this environment.
4. Dispatch with the approved `feature_id` and `admission_id`, set `dry_run`
   to true and leave the bundle and revision fields empty. Supply the target
   version, kernel and linux/amd64 **manifest** digest in `image_digest`.
   The image admission separately pins the parent OCI index digest.

The `snapd-50557676790-1` preview pairs the [private upload](https://github.com/luminusOS/system-extensions/actions/runs/50557676790/attempts/1)
with the [Workstation candidate](https://github.com/luminusOS/images/actions/runs/50073010371/attempts/2)
and its [kernel target](https://github.com/luminusOS/images/actions/runs/50081777409/attempts/1).
After dispatching from `main`, review the `testing-feature-admission`
deployment in GitHub Actions.

```sh
gh workflow run nvidia-testing-publish.yml -R luminusOS/images --ref main \
  -f feature_id=snapd -f admission_id=snapd-50557676790-1 -f dry_run=true \
  -f version=45.20261217.1 -f kernel=7.3.9-300.fc45.x86_64 \
  -f image_digest=sha256:2f463933beda887f686d0856a71adfa39effffb7adaf169692f23c307ba6d4eb
```

The preview logs the feature and admission IDs and the verified target,
archive and manifest hashes. A missing artifact, a different run attempt or
a mismatch ends verification. Do not reuse a preview result as a signing
decision. See [#225](https://github.com/luminusOS/images/issues/225).

### Publish a reviewed feature

The same workflow publishes schema 2 features whose files are ready for
distribution. The NVIDIA module signer and the NVIDIA revision indexes stay
on the bundle path. A feature that needs module signing cannot use this route.
The snapd producer registration grants no run or release approval. This
workflow does not change how Workstation installs snapd.

1. Register the producer repository ID, workflow on `main` and ordered
   filenames in `PRODUCERS`. Match the
   [producer recipe](https://github.com/luminusOS/system-extensions/blob/b1c7f2de67693085e8dc4a5249a43271a8338d0d/extensions/snapd/recipe.json)
   exactly. Each recipe has up to 64 distinct, sorted filenames with no
   directories. The build and recipe stay in `system-extensions`.
2. Review the image, target and producer attempts, add the corresponding
   `ADMISSIONS` entry and run the preview above. Review the actual files
   for distribution. Independently compute the SHA-256 of the exact
   `candidate.json` bytes, including the final newline, and compare it
   with the preview. This manifest binds the feature, target, producer
   and every file's size and SHA-256.
3. In a reviewed change to the [policy](../.github/scripts/workflow/testing_feature_policy.py),
   map that admission ID to the lowercase manifest SHA-256 in
   `PUBLICATIONS`. An admission on its own grants preview access only.
4. Dispatch from `main` with the same inputs and `dry_run=false`. Leave
   `bundle_key`, `bundle_sha256` and `revision` empty. The transfer job
   repeats the admission checks against the authenticated archive.

Configure `testing-feature-transfer` in `images` with the same read-only
relay settings as `testing-feature-admission`. Add the account ID variable
`TESTING_FEATURE_R2_ACCOUNT_ID` and the secrets `TESTING_FEATURE_R2_ACCESS_KEY_ID`
and `TESTING_FEATURE_R2_SECRET_ACCESS_KEY` for read and insert access to
`luminusos-testing-features` only. Keep module keys, OpenPGP keys and
public bucket credentials out of this environment. Only the approved files
and `candidate.json` enter staging. The relay envelope stays private.

After approval in `testing-publish`, a fresh runner reads staging with the
existing staging read credentials. It checks the approved manifest, producer,
target and all payloads before writing to `luminus-downloads` under
`features/testing/<feature_id>/<manifest_sha256>/`. The public job uses
the same publication lock as NVIDIA. It attests the receipt and retains it
with its attestation bundle in `testing-feature-publication-receipt`.

Both buckets use insert-only writes. The manifest goes last, so readers
must wait for it before using a release. Retry the same dispatch after an
interruption. Matching files are reused. A different object at an existing
key stops publication and requires investigation. A new manifest gets a
new prefix.

## Revisions

Leave the `revision` input of both workflows empty. The candidate takes the next
unpublished number for that driver version and the publisher uses the one the
bundle signs. Publishing a second revision for an image digest that already has
a complete legacy publication keeps that publication and only updates the
`sysupdate` layout, after checking it the way a host would. The job summary says
so: hosts reading the legacy layout stay on the older driver for that image.

A driver release starts its own revision sequence. Update the approved driver
recipe and its input digests together. A packaging fix increments the revision
of the existing driver. Both can reuse the same Workstation target when the
kernel, architecture, Fedora major version and module signing certificate
still match. Hosts verify the driver version against the signed binding,
manifest and archive before loading the firmware.

Publish a candidate before building the next one. Two candidates built from the
same index take the same number, and the second is rejected.

## Index expiry

`systemd-sysupdate` stops accepting an index at 00:00 UTC on its `BEST-BEFORE`
date. Publication and renewal check this deadline again before writing. The
marker uses the SHA-256 of an empty file. Renewal also replaces the zero hash
on older signed indexes while preserving every revision and file digest.

The `Refresh NVIDIA testing indexes` workflow runs weekly and moves the date 30 days
ahead without changing what the index lists. Each of its three jobs waits for
the approval of its environment, so a run left unapproved renews nothing. Every
index under `sysupdate/testing/nvidia/` is renewed; delete an index to retire its
kernel.

A candidate carries the date of the day it was built. If a refresh runs between
building and publishing it, publication fails with `new index expires before the
published one`; build a new candidate.

Automatic renewal weakens one protection. The refresh refuses an index when a
newer `rev_*` directory exists under its prefix, but someone able to write the
bucket could delete those, restore an older signed index and have it renewed. A
host would then not see later revisions, and one installing the driver for the
first time would get an older one.

## Recovery

All writes are conditional. Revision files are only ever inserted, and the index
is replaced only if it still has the `ETag` that was read.

| Symptom | Cause | Action |
| --- | --- | --- |
| `upload rejected` before the index | Interrupted upload | Run the publisher again with the same bundle. |
| `published index does not verify` after a publication | `SHA256SUMS` written, signature not | Run the publisher again with the bundle that wrote it. |
| `signature invalid` after a refresh | The same, during a refresh | Re-run only the failed `apply` job; it reuses the signed files. |
| `published index is expired` | No refresh for 30 days | Dispatch the refresh with that prefix as `expired_prefix`. |
| `unlisted newer revision` | A publication stopped before its index | Run the publisher again with the same bundle. If it is gone, delete that unlisted `rev_*` directory. |
| `immutable object conflict` under `sysupdate/` | The revision number is taken by other content | Build a candidate with a higher explicit `revision`. |
| `immutable object conflict` under `sysext/` | A legacy publication of that image digest stopped halfway | Run the publisher with the same bundle. If it is gone, delete that incomplete digest prefix. |

If the bundle or the signed files are gone and the index no longer verifies,
delete `SHA256SUMS` and `SHA256SUMS.gpg` of that prefix only. Never delete a
`rev_*` directory that hosts may have installed. Then build a candidate with an
explicit `revision` higher than every `rev_*` directory under the prefix and
publish it. The new index lists only that revision.

A refresh can renew an index while a publication is uploading. The publisher
then stops with `published index changed during publication`, and the same bundle
may now expire before the published index. Build a new candidate with an explicit
`revision` one above the uploaded one.

`published index does not verify` can also mean a refresh is half applied. Wait
for its `apply` job, or re-run it, before publishing again.

The public URL caches the index for five minutes. Wait that long before judging
the result of a repair.

## Conditional writes on R2

R2 documents `If-Match` and `If-None-Match` for `PutObject`. Before replacing an
index, the refresh writes the current bytes back with an `ETag` that cannot
match and stops unless R2 answers `412`. The first approved run that has an index
to renew is therefore the first check of `If-Match` against the real bucket.
