# Historical Workstation private pack contract

The `private_pack` input to `historical-core-acquisition.yml` defaults to
false. The default path retains the historical cache-only build. When it is
true, the same job acquires the fixed historical Core and runs the export and
pack supervisor. No writer credentials are provided to this job.

After successful verification and workspace cleanup, the `private-pack` step
provides `object_key`, `archive_sha256`, `archive_size`, and `manifest_digest`
as step outputs. The archive is local to the job at
`$RUNNER_TEMP/historical-workstation-RUN_ID-RUN_ATTEMPT-transport/workstation-oci.zip`.
These facts are not authorization, provenance, or an attestation. The archive
is not transferred and is not available to a later job after the hosted runner
is discarded. A future transport step must execute before that happens or use a
separately reviewed private transfer mechanism.

The export validates the GitHub repository, repository ID, main ref, dispatch
event, workflow path, hosted runner, run ID and attempt. The object key uses
the GitHub workflow SHA. This local context check does not independently
authorize a producer. After merge, an independent consumer policy must pin the
reviewed workflow SHA, repository ID `1118572971`, workflow path, main ref,
event, exact run and attempt, historical Core and Workstation source. The
consumer must reject missing or mismatched policy and facts.

The proposed `workstation-candidate-writer` environment has not been configured
or assumed to exist. Writer credentials and a transport stage are not part of
this slice. Attestation requires a separately reviewed fresh-runner design
and a defined way to make the attestation bundle available; neither is
implemented by the pack step.
