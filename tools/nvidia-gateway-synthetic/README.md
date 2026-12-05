# Synthetic BuildKit gateway experiment

This experiment is not an NVIDIA release gate. It uses a random nonce in an LLB scratch snapshot and one `client.Build` call. The callback requires `CapReturnResult`, solves a snapshot, reads the nonce through its reference and returns the same result to the OCI exporter.

The `swap` negative control deliberately breaks that invariant: it measures the original reference, then solves and returns a different snapshot in the same callback and builder. The independent verifier must reject that OCI archive specifically because its nonce differs from the measured nonce. The `reject` control changes the expected digest and requires the build to fail with `nonce measurement mismatch` and no output archive. Neither control touches a real NVIDIA image, R2, secrets, stable or ASUS.

The module pins Go 1.27.4 as its minimum in `go.mod` and [BuildKit v0.35.1](https://github.com/moby/buildkit/blob/v0.35.1/go.mod), whose own minimum is Go 1.26.8. The versioned [Build API](https://github.com/moby/buildkit/blob/v0.35.1/client/build.go) and [gateway API](https://github.com/moby/buildkit/blob/v0.35.1/frontend/gateway/client/client.go) define the interfaces used here.

## Checks without BuildKit

```sh
go mod verify
go test -race -cover ./...
go vet ./...
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_verify test_controls test_cleanup
```

Unit tests use fakes and generated OCI fixtures. They do not demonstrate BuildKit runtime behavior.

## Automated hosted runtime controls

`.github/workflows/nvidia-gateway-synthetic.yml` provides a manually dispatched, GitHub-hosted synthetic run. It verifies the Go archive checksum, runs the unit tests, starts a digest-pinned BuildKit daemon without network access, and executes the controls below. It does not publish the OCI archives or use secrets. The workflow fails if setup, a control, or resource cleanup verification fails. An EXIT trap and an `always()` step independently attempt cleanup of the run-labelled container and volume; forced termination can prevent both from running. The daemon image remains in the runner's shared image cache until the ephemeral runner is destroyed. A workflow definition alone is not evidence that the hosted run succeeded.

Cleanup failures report only an allowlisted operation and error code. Object and parent metadata are unavailable: the removal callback does not expose verified descriptors for the failed object and its parent, and reopening a reported path could inspect a replacement or follow a symlink. An owner-read failure on retry can follow partial removal; it does not establish the original failure's cause.

The CI-callable harness below requires an already provisioned, trusted, isolated BuildKit daemon and a Go toolchain. It does not provision infrastructure or dispatch a workflow. Set `BUILDKIT_ADDR` to that daemon and `SCRATCH` to a disposable directory:

```sh
go build -o "$SCRATCH/synthetic-gateway" .
PYTHONDONTWRITEBYTECODE=1 python3 controls.py \
  --binary "$SCRATCH/synthetic-gateway" \
  --address "$BUILDKIT_ADDR" --scratch "$SCRATCH"
rm "$SCRATCH/synthetic-gateway"
```

The harness creates and removes its own temporary directory. It requires a successful `accept` archive verified against the measured nonce; a successful `swap` archive with exactly one nonce rejected specifically for nonce mismatch; and a failed `reject` build with the expected error and no archive. A connection failure, zero or multiple nonces, other verifier error, missing archive or wrong exit status fails the harness. The mismatched swap archive is never promoted and is removed with the temporary directory.

The verifier checks descriptor media types, sizes and SHA-256 digests, the image config `os` and `architecture`, any manifest descriptor platform, and the synthetic layer nonce. OCI makes descriptor platform optional; when present it must match `linux/amd64`. This verifier is deliberately restricted to the synthetic scratch image and is not a general OCI compliance or hostile-archive validator. A successful hosted run would prove only the tested synthetic scenario on that daemon; it would not qualify the production NVIDIA build or establish source trust.

The hosted workflow also runs `--scenario dockerfile` against the public
`dockerfile-fixture/Containerfile`. It uses the daemon's built-in
`dockerfile.v0` frontend and a scratch base, without a syntax directive or
network-dependent build inputs. The callback reads `/nonce` from the frontend
result and returns that same result without replacing its metadata. The
verifier checks the fixture's Env, Entrypoint, Labels, WorkingDir and User,
plus each layer digest and uncompressed diff ID. Swap and reject are negative
controls, not production behavior.

The [v0.35.1 daemon source](https://github.com/moby/buildkit/blob/v0.35.1/cmd/buildkitd/main.go)
registers `dockerfile.v0` by default; the pinned image's effective frontend
availability is not established until the hosted control runs. No local
rootless runtime result or hosted result is implied. This fixture does not
measure a Workstation kernel, verify an RPM, create an attestation, or
authorize publication.
