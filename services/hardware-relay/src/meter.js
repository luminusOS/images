export function meterBody(body, { expectedLength, limit, digest }) {
  const result = { complete: false, failure: null, bytes: 0, sha256: null };
  const refuse = (failure) => {
    result.failure = failure;
    throw new Error(`body refused: ${failure}`);
  };
  const transform = new TransformStream({
    async transform(chunk, controller) {
      if (!(chunk instanceof Uint8Array)) refuse("length");
      result.bytes += chunk.byteLength;
      if (result.bytes > limit) refuse("limit");
      if (result.bytes > expectedLength) refuse("length");
      await digest.update(chunk);
      controller.enqueue(chunk);
    },
    async flush() {
      if (result.bytes !== expectedLength) refuse("length");
      result.sha256 = await digest.finalize();
      result.complete = true;
    },
  });
  return { stream: body.pipeThrough(transform), result };
}
