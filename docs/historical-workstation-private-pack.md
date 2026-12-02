# Historical Workstation private retention contract

`historical-core-acquisition.yml` defaults to the historical cache-only build.
`private_pack` opts into a locally verified Workstation ZIP. `private_retain`
is a separate opt-in and requires `private_pack`; selecting it alone fails.

After the build and pack finish, a dedicated step uses the existing R2 adapter
to upload the ZIP. Writer credentials are only passed to that step. A separate
GitHub-hosted job downloads the object using reader credentials, verifies the
bytes, archive structure, OCI manifest, layers and diff IDs, and attests the
downloaded ZIP. A failed upload or verification stops the attestation. The
adapter requires a key scoped to repository ID, run, attempt and workflow SHA,
and rejects mismatched facts. Only the key, archive digest and size, and OCI
manifest digest pass between jobs; the ZIP is not a GitHub Actions artifact.
An upload may remain in R2 when a later step fails; re-running an attempt
uses a different key.

The owner permits the Workstation attestation metadata to be public and
potentially durable, including the subject name and SHA-256 and the workflow,
repository, run identity and predicate fields. The pinned
[`actions/attest` revision](https://github.com/actions/attest/tree/1e69f48acb82d1966a394da916b4c1698aa569d6)
uploads attestations to GitHub and uses public-good Sigstore for public
repositories. Disabling the separate artifact metadata storage record does not
disable that upload. The ZIP bytes must remain private in R2.

The attestation binds the signing identity to the digest of the checked
readback. It does not independently establish that the build was correct, that
the source was authorized by a consumer, or that a release is safe. A
consumer needs its own policy pinning the reviewed workflow revision,
repository ID `1118572971`, main ref, event, exact run and attempt, historical
Core and Workstation source. Synthetic R4 results do not authorize stable
releases or device deployment.

This design trusts the GitHub-hosted runner and isolated BuildKit; it does not
claim protection from a compromised host. The existing R2 bucket's privacy,
the proposed `WORKSTATION_R2_WRITER_*` and `WORKSTATION_R2_READER_*`
credentials, their least-privilege permissions, their availability in the
relevant environments, and `workstation-candidate-reader` environment controls
have not been verified or configured. No real upload, readback, attestation or
workflow dispatch has been performed for this integration. Missing credentials
or failed validation must fail the job, not fall back to a public transfer.
