import zlib from 'node:zlib';

/** Undo HTTP content codings with a bound on the wire body and every decoded stage. */
export function decodeResponseBody(body: Buffer, contentEncoding: string | undefined, maxBytes: number): Buffer {
  if (body.length > maxBytes) throw new Error(`Response exceeded the ${maxBytes}-byte body limit.`);
  const encodings = (contentEncoding ?? '').split(',').map((value) => value.trim().toLowerCase()).filter(Boolean);
  if (encodings.length > 3) throw new Error('Content encoding exceeded the 3-layer safety limit.');
  if (encodings.some((encoding) => !['identity', 'gzip', 'x-gzip', 'deflate', 'br'].includes(encoding))) {
    throw new Error(`Unsupported content encoding '${contentEncoding}'.`);
  }
  const zlibOptions = { maxOutputLength: maxBytes };
  let decoded = body;
  // Content-Encoding lists application order; undo every layer in reverse order.
  for (const encoding of encodings.reverse()) {
    if (encoding === 'gzip' || encoding === 'x-gzip') decoded = zlib.gunzipSync(decoded, zlibOptions);
    else if (encoding === 'deflate') decoded = zlib.inflateSync(decoded, zlibOptions);
    else if (encoding === 'br') decoded = zlib.brotliDecompressSync(decoded, zlibOptions);
  }
  return decoded;
}
