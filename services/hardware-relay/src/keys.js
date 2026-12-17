export function candidatePrefix({ repository, workflowRef, repositoryId, runId, runAttempt }) {
  const prefix = workflowRef === `${repository}/.github/workflows/feature-handoff.yml@refs/heads/main`
    ? "private-envelopes/v1"
    : "candidates";
  return `${prefix}/${repositoryId}/${runId}/${runAttempt}`;
}

export function archiveKey(identity) {
  return `${candidatePrefix(identity)}/candidate.tar`;
}

export function receiptKey(identity) {
  return `${candidatePrefix(identity)}/receipt.json`;
}

export function authenticatedMetadata(identity, archiveSha256) {
  return {
    repository: identity.repository,
    repository_id: identity.repositoryId,
    workflow_ref: identity.workflowRef,
    ref: identity.ref,
    sha: identity.sha,
    run_id: identity.runId,
    run_attempt: identity.runAttempt,
    archive_sha256: archiveSha256,
    jti: identity.jti,
  };
}

export function buildReceipt(identity, { archiveSha256, archiveSize, receivedAt }) {
  const receipt = {
    archive_key: archiveKey(identity),
    archive_sha256: archiveSha256,
    archive_size: archiveSize,
    jti: identity.jti,
    received_at: receivedAt,
    ref: identity.ref,
    repository: identity.repository,
    repository_id: identity.repositoryId,
    run_attempt: identity.runAttempt,
    run_id: identity.runId,
    schema: 1,
    sha: identity.sha,
    workflow_ref: identity.workflowRef,
  };
  return `${JSON.stringify(receipt)}\n`;
}
