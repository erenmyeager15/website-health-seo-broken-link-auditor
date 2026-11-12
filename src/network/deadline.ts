/** A fixed operation deadline shared by redirects, DNS, and the response stream. */
export async function withDeadline<T>(
  operation: (signal: AbortSignal) => Promise<T>,
  timeoutMs: number,
  label: string,
): Promise<T> {
  const controller = new AbortController();
  const timeoutError = Object.assign(new Error(`${label} exceeded its ${timeoutMs}ms deadline.`), { code: 'ETIMEDOUT' });
  let rejectTimeout!: (error: Error) => void;
  const expired = new Promise<never>((_, reject) => { rejectTimeout = reject; });
  const timer = setTimeout(() => {
    controller.abort(timeoutError);
    rejectTimeout(timeoutError);
  }, timeoutMs);
  try { return await Promise.race([operation(controller.signal), expired]); }
  finally { clearTimeout(timer); }
}
