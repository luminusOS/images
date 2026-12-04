# Hardware relay Worker

Private, insert-only transport between `luminusOS/hardware-support` (producer)
and `luminusOS/images` (consumer). It implements the transport described in
`hardware-support/docs/candidate-handoff.md`: one private R2 object per
producer attempt, written only through a GitHub Actions OIDC authenticated
`PUT`, readable by `images` through a separate read-only credential.

This directory is source only. Nothing here is deployed, and no Cloudflare
account, bucket, secret, `stable` or ASUS machine is touched by the tests.
The relay authenticates the producer identity and binds it to the received
bytes. It does not parse the archive, validate `candidate.json`, authorize a
release, or replace the admission checks in `images`.

## Request contract

`PUT /v1/candidates` (any other path or a query string is `404`, any other
method is `405` with `Allow: PUT`).

| Header | Requirement |
| --- | --- |
| `Authorization: Bearer <GitHub OIDC JWT>` | Required. |
| `Content-Length` | Required (`411` if absent), canonical decimal, a positive multiple of 10240 (the USTAR record size of the packer), at most `MAX_ARCHIVE_BYTES` (`413` before the body is read). |
| `X-Archive-Sha256` | Required, 64 lowercase hex characters. R2 verifies it atomically on `put` and the Worker independently hashes the bytes it streams; a difference is `400 digest_mismatch` and nothing is stored. |
| `Content-Encoding` | Absent or `identity`. |

Responses are JSON with `cache-control: no-store`. Errors are
`{"error":{"code","message"}}` and never echo the token, stack traces or
binding names. Codes: `invalid_token` 401, `invalid_length` 400,
`invalid_digest_header` 400, `length_mismatch` 400, `digest_mismatch` 400,
`missing_body` 400, `length_required` 411, `payload_too_large` 413,
`unsupported_encoding` 415, `token_replayed` 409, `object_exists` 409,
`misconfigured` 500, `internal_error` 500, `jwks_unavailable` 503,
`replay_guard_unavailable` 503, `storage_unavailable` 502 or 503,
`receipt_conflict` 409 and `receipt_reconciliation_failed` 500. Success is `201`
with `archive_key`, `receipt_key`, `archive_sha256` and `archive_size`.

## Object layout

Keys come only from authenticated claims, never from the request path or any
header:

```text
candidates/<repository_id>/<run_id>/<run_attempt>/candidate.tar
candidates/<repository_id>/<run_id>/<run_attempt>/receipt.json
```

The archive key matches the handoff contract (`REPOSITORY_ID/RUN_ID/ATTEMPT`).
`archive_sha256` and `sha` are not part of the key because the contract allows
one object per attempt; binding them in the key would let one attempt store
several different archives. They are bound in the receipt and in the
archive's `customMetadata` (`repository`, `repository_id`, `workflow_ref`,
`ref`, `sha`, `run_id`, `run_attempt`, `archive_sha256`, `jti`; about 1 KB at
the maximum identity sizes, under the 2048-byte R2 limit).

`receipt.json` is canonical sorted JSON plus one newline, with `schema: 1`,
`archive_key`, `archive_sha256`, `archive_size`, `jti`, `received_at`, `ref`,
`repository`, `repository_id`, `run_attempt`, `run_id`, `sha`,
`workflow_ref`. Its identity fields map one-to-one to
`AuthenticatedArchiveBinding` in the admission prototype
(`archive_sha256`, `repository`, `workflow_ref`, `ref`, `sha`, `run_id`,
`run_attempt`).

Consumer rules for `images` (read-only credential): admit a candidate only if
both objects exist, the receipt hash and size equal the hash and size of the
archive bytes that `images` reads itself, and the receipt identity equals the
expected producer. The receipt is the commit marker. The manifest SHA-256 is
not known to the relay and must still be supplied to `images` independently.

## Authentication

`src/oidc.js` verifies RS256 with Web Crypto and fails closed:

- header: only `alg`, `kid`, `typ`, `x5t`; `alg` must be `RS256`, `typ` `JWT` when
  present, `x5t` optional nonempty canonical base64url metadata. Key selection
  still requires `kid` and verifies the signature; strict JSON (duplicate members, `NaN`, lone surrogates and depth
  above 32 are refused); canonical base64url.
- claims: `iss` is GitHub, `aud`, `sub`, `repository`, `repository_id`,
  `event_name` and `workflow_ref` equal the configuration, `ref` is
  `refs/heads/main`, `sha` is 40 lowercase hex, `run_id` and `run_attempt` are
  canonical decimal strings up to 2^63-1, `jti` is printable ASCII up to 256
  characters. If either `job_workflow_ref` or `job_workflow_sha` is present,
  both must match `workflow_ref` and `sha` respectively; a different reusable
  workflow is refused. `workflow_sha` is pinned when `ALLOWED_WORKFLOW_SHA` is set.
- time: `iat` and `nbf` may lead the clock by at most `CLOCK_SKEW_SECONDS`
  (default 30, maximum 60); `exp` has no tolerance; `exp - iat <= 600`.
- keys: `src/jwks.js` fetches `https://token.actions.githubusercontent.com/.well-known/jwks`
  (no redirects, 5 s timeout, 64 KiB cap), keeps only RSA keys of 2048 to 4096
  bits with `e = 65537`, a unique `kid`, `use` `sig` when present and no private
  members.
  Keys are cached for 10 minutes, an unknown `kid` forces at most one refetch
  per minute (concurrent lookups share it), and a stale cache is served for at
  most one hour when GitHub is unreachable. After that the relay answers `503`.
  The cache holds public keys only and is shared by requests in one isolate.

## Replay guard and write ordering

`JtiReplayGuard` is a SQLite-backed Durable Object. It is sharded by the first
hex digit of `SHA-256(jti)` (`jti-shard-0` to `jti-shard-f`), so a given `jti`
always reaches the same object. `consume` runs one `INSERT ... ON CONFLICT DO
NOTHING RETURNING` with no `await` between check and write, which makes the
decision atomic under concurrent calls. Rows are kept until the token `exp`
plus 60 s; an alarm deletes only expired rows and re-arms for the earliest
remaining one.

Order for one request, and the invariant at each step:

1. Route, method, configuration, bearer token: no state touched.
2. OIDC verification and then `Content-Length`, `Content-Encoding` and
   `X-Archive-Sha256` validation: no state touched, so a malformed request
   does not burn the token.
3. `JtiReplayGuard.consume`: from here the token is spent. It is never
   released, so a failure after this point needs a new token. A guard error is
   `503` before any write.
4. Archive `put` of a metered stream with `onlyIf: { etagDoesNotMatch: "*" }`
   and `sha256`: R2 commits only if the key is free and the checksum matches.
   `null` is `409 object_exists`; checksum, length and size failures leave no
   object.
5. Receipt `put` with the same `onlyIf`. If the put throws, read the receipt
   before deciding whether to roll back:

| Receipt reconciliation | Result |
| --- | --- |
| Missing (`get` returns `null`) | Delete the newly created archive and return `502`. A failed delete is logged as `archive_rollback_failed`. |
| Present and all JSON fields exactly match the generated receipt | Preserve both objects and return `201`. The comparison includes the request identity, digest, size and timestamp. |
| Present but invalid, oversized, or different | Preserve both objects; return `409 receipt_conflict` for operator investigation. |
| `get` or body read fails | Preserve the archive; return `500 receipt_reconciliation_failed` for operator investigation. |
| Conditional receipt `put` returns `null` | Preserve the archive and existing receipt; return `409 object_exists`. |

The token remains consumed in every case after step 3. An interruption or
failed rollback can leave an archive without a receipt; consumers must refuse
it. A conflict or failed reconciliation can leave a pair that does not match;
consumers must verify both objects and their expected identity before admission.
Investigate such states before retrying. R2 and the Durable Object do not share
a transaction, and abrupt termination or ambiguous network failures can leave
unresolved states; this procedure does not claim atomic multi-object commits.

## Configuration

`wrangler.jsonc` contains placeholders only. A value starting with
`REPLACE_WITH_` or an invalid value makes every request `500 misconfigured`,
so an unconfigured deployment refuses all uploads.

| Variable | Meaning |
| --- | --- |
| `OIDC_AUDIENCE` | Audience requested by the workflow (`aud`). |
| `ALLOWED_REPOSITORY`, `ALLOWED_REPOSITORY_ID` | `owner/name` and immutable numeric ID. |
| `ALLOWED_WORKFLOW` | `.github/workflows/<file>.yml`; the expected `workflow_ref` is `<repository>/<workflow>@refs/heads/main`. |
| `ALLOWED_SUBJECT`, `ALLOWED_EVENT` | Exact `sub` and `event_name`. |
| `ALLOWED_WORKFLOW_SHA` | Optional pin of the `workflow_sha` claim. |
| `MAX_ARCHIVE_BYTES` | At most 536870912 (the contract maximum). |
| `CLOCK_SKEW_SECONDS` | Optional, 0 to 60. |

Bindings: `RELAY_BUCKET` (private R2 bucket) and `JTI_REPLAY_GUARD`
(`JtiReplayGuard`, migration `v1` with `new_sqlite_classes`).
`workers_dev` and preview URLs are off. Attach a route or custom domain at
deployment. Logs and traces are enabled; log lines are structured JSON and
contain only identifiers and reason codes, never tokens.

## Tests

Offline, with Node 22.18 or newer and no packages:

```sh
cd services/hardware-relay
npm test
```

`test/` uses `node:test`, Node's built-in `crypto`, `node:sqlite` and Web
Streams. A fake R2 mirrors `put` semantics (`onlyIf`, `sha256`, `null` on a
failed precondition), and the real `JtiReplayGuard` runs against an in-memory
SQLite behind a fake storage object. The `cloudflare:workers` import resolves
to a stub through `test/register-stubs.mjs`.

The suite covers a valid upload with insert-only options, exact `sha256` and
metadata; sequential and concurrent `jti` replay; concurrent uploads for one
attempt; occupied archive and receipt keys; invalid, expired, not-yet-valid,
wrong-`alg`, wrong-repository, wrong-branch and tampered tokens; weak,
ambiguous and rotated keys; digest, length and size violations (including
that an oversized `Content-Length` never reads the body); `405` and `404`;
misconfiguration; R2 and guard failures with rollback; and the Durable Object
alarm.

## Limitations

- Not exercised against Cloudflare itself. Supplementary checks against
  `wrangler dev --local` (workerd 1.20261012.1, local R2 and Durable Objects)
  confirmed `crypto.DigestStream`, `FixedLengthStream`, `onlyIf`, the `sha256`
  put option, SQLite Durable Object concurrency (1 winner in 20 racing
  requests) and a 64 MiB streamed upload. Those smoke scripts are not part of
  the repository. A staging run against a real bucket must confirm
  `etagDoesNotMatch: "*"` and the `sha256` option on production R2 before use.
- Request body size is capped by the zone's Cloudflare plan (100 MB Free and
  Pro, 200 MB Business, configurable up to 5 GB on Enterprise) before the
  Worker runs. Carrying the 512 MiB contract maximum needs an Enterprise
  upload limit; otherwise set `MAX_ARCHIVE_BYTES` to the plan limit.
- The binding gives the Worker full bucket access. Insert-only behavior comes
  from the code path and conditional writes, not from IAM; the single
  `delete` is the rollback of an archive created by the same request. Give
  `images` an R2 API token scoped to read-only on this bucket, and keep
  deployment credentials out of the build repository.
- There is no request rate limiting in code. Add a Cloudflare rate limiting
  rule on the route. Unauthenticated callers cost one RSA verification each.
- Clock skew between GitHub, the Worker and the Durable Object is handled only
  by the configured tolerance and the 60 s retention margin.
- `x5c`, `x5t` and `x5t#S256` JWKS members are ignored, not validated.
- The Worker does not validate tar content, `candidate.json`, the target or
  the manifest digest; `images` admission does that.
- `JwksCache` and `meterBody` are tested with injected fetch, clock, digest
  and fixed-length stream factories, not with the Workers runtime classes
  (only the local workerd smoke above exercised those).
