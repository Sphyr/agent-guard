import { SphyrError, SphyrRateLimitError } from './errors';

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_BASE_DELAY_MS = 200;
const DEFAULT_MAX_DELAY_MS = 2_000;

export const MAX_RETRY_ATTEMPTS = 3;
export const MAX_RETRY_ELAPSED_MS = 30_000;
/**
 * @security client-side cap on server-supplied retry_after_ms.
 * A hostile gateway returning retry_after_ms > 60s would otherwise stall
 * the client indefinitely, amplifying any DoS attack on the gateway into
 * a hang on every agent runtime that consumed the response.
 */
export const MAX_RETRY_AFTER_MS = 60_000;

type RetryReason = 'rate_limit' | 'transient' | 'timeout';

export interface RetryTelemetryEvent {
  attempt: number;
  elapsed_ms: number;
  reason: RetryReason;
  timeout_ms: number;
}

export interface RetryClassifiedError {
  reason: RetryReason;
  retryAfterMs?: number;
  originalError: unknown;
}

export interface RetryExecutionOptions<T> {
  /**
   * Executes one attempt.
   *
   * Transport implementations own hard request timeouts. The retry policy passes
   * timeoutMs metadata for transport enforcement and error classification, but it
   * does not forcibly terminate operations that ignore cancellation.
   */
  operation: (input: { attempt: number; timeoutMs: number; signal: AbortSignal }) => Promise<T>;
  timeoutMs?: number;
  maxAttempts?: number;
  maxElapsedMs?: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
  now?: () => number;
  random?: () => number;
  sleep?: (ms: number) => Promise<void>;
  onAttempt?: (event: RetryTelemetryEvent) => void;
  onRetry?: (event: RetryTelemetryEvent) => void;
  onGiveUp?: (event: RetryTelemetryEvent) => void;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function classifyError(error: unknown): RetryClassifiedError | null {
  if (isObject(error) && error.name === 'TimeoutError') {
    return {
      reason: 'timeout',
      originalError: error,
    };
  }

  // 2. SphyrError — trust the retryable flag from the server JSON envelope
  //    The server's RETRYABLE_CODES Set is the single source of truth; client
  //    never re-computes which codes are retryable.
  if (error instanceof SphyrError) {
    if (!error.retryable) return null;
    const reason: RetryReason = error instanceof SphyrRateLimitError ? 'rate_limit' : 'transient';
    return {
      reason,
      retryAfterMs: error instanceof SphyrRateLimitError ? error.retryAfterMs : undefined,
      originalError: error,
    };
  }

  // 3. Anything else — don't retry. Plain-object errors and unknown types
  //    fall through here (duck-typing of error.code is removed).
  return null;
}

function calculateJitterDelay(attempt: number, baseDelayMs: number, maxDelayMs: number, random: () => number): number {
  const exponential = Math.min(baseDelayMs * 2 ** (attempt - 1), maxDelayMs);
  const jitterMultiplier = 0.5 + random() * 0.5;
  return Math.round(exponential * jitterMultiplier);
}

/**
 * Execute the retry policy against an async operation.
 *
 * Contract: if the retry budget is exhausted on a retryable error, that error
 * is re-thrown unchanged — its `retryable` flag is NOT cleared. Callers MUST
 * treat any exception thrown by this function as terminal and MUST NOT re-retry
 * based on the retryable flag without introducing their own backoff.
 */
export async function executeWithRetry<T>(options: RetryExecutionOptions<T>): Promise<T> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxAttempts = options.maxAttempts ?? MAX_RETRY_ATTEMPTS;
  const maxElapsedMs = options.maxElapsedMs ?? MAX_RETRY_ELAPSED_MS;
  const baseDelayMs = options.baseDelayMs ?? DEFAULT_BASE_DELAY_MS;
  const maxDelayMs = options.maxDelayMs ?? DEFAULT_MAX_DELAY_MS;
  const now = options.now ?? Date.now;
  const random = options.random ?? Math.random;
  const sleep = options.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));

  const startedAt = now();
  let lastError: unknown;

  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    options.onAttempt?.({
      attempt,
      elapsed_ms: now() - startedAt,
      reason: 'transient',
      timeout_ms: timeoutMs,
    });

    try {
      // Transport layer owns timeout enforcement; retry policy only classifies outcomes.
      return await options.operation({
        attempt,
        timeoutMs,
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (error: unknown) {
      lastError = error;
      const classified = classifyError(error);
      const elapsedMs = now() - startedAt;

      if (!classified) {
        options.onGiveUp?.({
          attempt,
          elapsed_ms: elapsedMs,
          reason: 'transient',
          timeout_ms: timeoutMs,
        });
        throw error;
      }

      const isFinalAttempt = attempt >= maxAttempts;
      // @security cap server-supplied retryAfterMs at MAX_RETRY_AFTER_MS to
      // prevent hostile gateway delay amplification. Math.max(0, ...) guards against
      // negative values; the existing classifier should never produce them, but
      // defense-in-depth against future classifier changes.
      const delayMs =
        classified.retryAfterMs !== undefined
          ? Math.min(Math.max(0, classified.retryAfterMs), MAX_RETRY_AFTER_MS)
          : calculateJitterDelay(attempt, baseDelayMs, maxDelayMs, random);
      const exceedsBudget = elapsedMs + delayMs > maxElapsedMs;

      if (isFinalAttempt || exceedsBudget) {
        options.onGiveUp?.({
          attempt,
          elapsed_ms: elapsedMs,
          reason: classified.reason,
          timeout_ms: timeoutMs,
        });
        throw classified.originalError;
      }

      options.onRetry?.({
        attempt,
        elapsed_ms: elapsedMs,
        reason: classified.reason,
        timeout_ms: timeoutMs,
      });
      await sleep(delayMs);
    }
  }

  throw lastError ?? new Error('executeWithRetry: no attempts made — maxAttempts must be >= 1');
}
