# Hardware relay identity prototype

This source-only experiment verifies the signature and selected identity claims
of a GitHub Actions OIDC token using an independently supplied policy and JWKS.
It does not authenticate an artifact, establish that the workflow built any
particular bytes, prevent token replay, authorize publication, or access a
network. It is not integrated into the relay and must not be deployed as-is.

`verify_identity` accepts an encoded token, trusted JWKS JSON bytes, a `Policy`,
and a producer dictionary with `repository`, `repository_id`, `workflow`,
`commit`, `run_id`, and `attempt`. The caller must supply the policy and keys
from a separate trusted channel, not from the token or producer record. The
issuer is fixed to GitHub Actions. The exact audience, subject, repository ID
and name, ref, event, workflow path, and workflow SHA come from the policy.
The source commit and run identifiers are compared against the producer
dictionary; this comparison does not authenticate the rest of that dictionary.
When present, `job_workflow_ref` and `job_workflow_sha` must both match the
authorized `workflow_ref` and source `sha` respectively; other reusable
workflows are rejected. A trusted clock is required.

The verifier accepts the known public metadata fields `x5c`, `x5t`, and
`x5t#S256`, checks their bounded encoding, and excludes them from key selection
and signature verification. It does not validate certificates, thumbprints,
certificate chains, or their correspondence to the RSA key. It does not
fetch URLs or use metadata as an alternative trust source. The tests use an
in-memory synthetic certificate; they do not trust a public provider key.
GitHub's published JWKS contained `x5c` and `x5t` fields when inspected, but
keys and formats can change. Provisioning, rotation, and compatibility require
separate design and review before any use beyond this prototype.

The JOSE header may also contain a nonempty canonical base64url `x5t`; this is
metadata, not an alternative to `kid` selection or RS256 signature verification.
Other unsupported header parameters remain rejected.

Successful verification returns only the token ID and expiration. A caller must
separately design and review key acquisition, freshness and rotation, durable
atomic replay prevention, artifact binding, and publication authorization.
Those mechanisms are outside this prototype.

## Run the tests

The test environment is separate from the repository development environment.
With uv 0.12.3 and Python 3.13, install the locked dependencies from the
repository root:

```sh
uv sync --project prototypes/hardware-relay --locked --no-build
```

This command downloads wheels from the package registry when they are not
cached. The lock contains hashes and pins the transitive dependencies. Run the
synthetic-key tests without external network access:

```sh
unshare -Urn prototypes/hardware-relay/.venv/bin/python -m unittest discover \
  -s prototypes/hardware-relay -p 'test_*.py'
```

The tests generate private keys in memory and do not use live tokens. The
standalone test environment is not a selected production runtime.
