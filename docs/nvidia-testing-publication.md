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

## Revisions

Leave the `revision` input of both workflows empty. The candidate takes the next
unpublished number for that driver version and the publisher uses the one the
bundle signs. Publishing a second revision for an image digest that already has
a complete legacy publication keeps that publication and only updates the
`sysupdate` layout, after checking it the way a host would. The job summary says
so: hosts reading the legacy layout stay on the older driver for that image.

Publish a candidate before building the next one. Two candidates built from the
same index take the same number, and the second is rejected.

## Index expiry

`systemd-sysupdate` refuses an index whose `BEST-BEFORE` date has passed. The
`Refresh NVIDIA testing indexes` workflow runs weekly and moves the date 30 days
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
