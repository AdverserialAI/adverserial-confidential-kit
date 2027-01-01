/**
 * Local signed-collateral cache and transient-retry helpers for the ACK
 * independent hardware verifier.
 *
 * Security invariants (fail-closed):
 *  - Every cached artifact is public, cryptographically signed trust material
 *    (Intel DCAP collateral verified to Intel's Root CA on every run, or
 *    NVIDIA's public NRAS P-384 JWKS).
 *  - The fresh TDX quote, report_data (nonce + TLS SPKI + receipt key + EHBP
 *    key), RTMR3 event log, NVIDIA EAT signatures, nonces, freshness windows,
 *    and submodule digests are STILL verified on every single run.
 *  - If cached collateral or JWKS ever fails verification (for example after a
 *    CRL, TCB, or JWKS key rotation), the verifier immediately bypasses cache
 *    and refetches live from the upstream authority before deciding.
 */
import { createHash, randomBytes } from 'node:crypto';
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { Quote, getCollateral, verify as verifyDcapQuote, PHALA_PCCS_URL, INTEL_PCS_URL } from '@phala/dcap-qvl';

export const DEFAULT_COLLATERAL_TTL_MS = 30 * 60_000;
const DEFAULT_FETCH_TIMEOUT_MS = 10_000;
const TRANSIENT_STATUSES = new Set([408, 429, 500, 502, 503, 504]);
const TRANSIENT_ERROR_CODES = new Set([
  'ECONNRESET', 'ECONNREFUSED', 'ETIMEDOUT', 'EAI_AGAIN', 'ENOTFOUND',
  'EPIPE', 'EHOSTUNREACH', 'ENETUNREACH', 'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT', 'UND_ERR_SOCKET'
]);

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Produce a concise, provider-neutral single-line error message for stderr. */
export function sanitizeVerifierError(raw) {
  const text = String(raw || '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[\x00-\x1f\x7f]/g, '')
    .replace(/https?:\/\/pccs\.phala\.network[^\s)]*/gi, 'TDX collateral endpoint')
    .replace(/pccs\.phala\.network/gi, 'TDX collateral endpoint')
    .replace(/\s+/g, ' ')
    .trim();
  if (!text) return 'hardware evidence rejected';
  return text.length > 180 ? `${text.slice(0, 177)}...` : text;
}

export function isTransientError(error) {
  if (!error) return false;
  const name = typeof error.name === 'string' ? error.name : '';
  if (name === 'TimeoutError' || name === 'AbortError') return true;
  const code = error.code || error.cause?.code;
  if (typeof code === 'string' && TRANSIENT_ERROR_CODES.has(code)) return true;
  const msg = String(error.message || error);
  if (/fetch failed|timed out|timeout|network|socket hang up|ECONNRESET|ETIMEDOUT|EAI_AGAIN/i.test(msg)) return true;
  const statusMatch = msg.match(/\b(408|429|500|502|503|504)\b/);
  if (statusMatch && /fetch|HTTP|returned|status/i.test(msg)) return true;
  return false;
}

export async function fetchWithRetry(
  url,
  init = {},
  { fetchImpl = fetch, retries = 2, baseDelayMs = 350, timeoutMs = DEFAULT_FETCH_TIMEOUT_MS } = {}
) {
  let lastError = null;
  for (let attempt = 0; attempt <= retries; attempt += 1) {
    try {
      const requestInit = init.signal
        ? init
        : { ...init, signal: AbortSignal.timeout(timeoutMs) };
      const response = await fetchImpl(url, requestInit);
      if (response.ok || !TRANSIENT_STATUSES.has(response.status) || attempt === retries) {
        return response;
      }
      lastError = new Error(`HTTP ${response.status}`);
    } catch (error) {
      lastError = error;
      if (attempt === retries || !isTransientError(error)) {
        throw error;
      }
    }
    if (baseDelayMs > 0) {
      await sleep(baseDelayMs * (attempt + 1));
    }
  }
  throw lastError || new Error('request failed');
}

async function readCacheEntry(cacheDir, fileName, ttlMs, now) {
  if (!cacheDir) return null;
  try {
    const raw = await readFile(join(cacheDir, fileName), 'utf8');
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || typeof parsed.cachedAt !== 'number') return null;
    const age = now() - parsed.cachedAt;
    if (!Number.isFinite(age) || age < 0 || age > ttlMs) return null;
    return parsed.data ?? null;
  } catch {
    return null;
  }
}

async function writeCacheEntry(cacheDir, fileName, data, now) {
  if (!cacheDir) return;
  try {
    await mkdir(cacheDir, { recursive: true, mode: 0o700 });
    const target = join(cacheDir, fileName);
    const temporary = `${target}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
    await writeFile(temporary, `${JSON.stringify({ cachedAt: now(), data })}\n`, { mode: 0o600 });
    await rename(temporary, target);
  } catch {
    // Cache persistence is strictly best-effort; never fail verification on disk errors.
    try {
      const target = join(cacheDir, fileName);
      await rm(`${target}.${process.pid}.tmp`, { force: true });
    } catch { /* ignore */ }
  }
}

export function tdxCollateralCacheKey(quoteBytes) {
  const hash = createHash('sha256');
  try {
    const quote = Quote.parse(quoteBytes);
    hash.update(quote.header.isSgx() ? 'sgx:' : 'tdx:');
    hash.update(String(quote.innerCertType()));
    hash.update(':');
    if (quote.innerCertType() === 5) {
      hash.update(quote.rawCertChain());
    } else {
      hash.update(quoteBytes.subarray(0, Math.min(quoteBytes.length, 512)));
    }
  } catch {
    hash.update(quoteBytes.subarray(0, Math.min(quoteBytes.length, 512)));
  }
  return `tdx-collateral-${hash.digest('hex').slice(0, 32)}.json`;
}

/**
 * Create a quote verifier that caches signed Intel DCAP collateral locally,
 * retries transient PCCS network blips, and falls back to Intel's official
 * PCS endpoint when the primary PCCS endpoint is unavailable.
 */
export function createCachedTDXQuoteVerifier({
  cacheDir = null,
  pccsURL = undefined,
  ttlMs = DEFAULT_COLLATERAL_TTL_MS,
  now = () => Date.now(),
  getCollateralImpl = getCollateral,
  verifyImpl = verifyDcapQuote,
  retries = 1,
  baseDelayMs = 350
} = {}) {
  const normalizedCustom = typeof pccsURL === 'string' && pccsURL.trim() ? pccsURL.trim() : null;
  const candidateURLs = normalizedCustom && normalizedCustom !== PHALA_PCCS_URL
    ? [normalizedCustom]
    : [PHALA_PCCS_URL, INTEL_PCS_URL];

  const fetchLiveCollateral = async (quoteBytes) => {
    let lastError = null;
    for (const url of candidateURLs) {
      for (let attempt = 0; attempt <= retries; attempt += 1) {
        try {
          return await getCollateralImpl(url, quoteBytes);
        } catch (error) {
          lastError = error;
          if (attempt < retries && isTransientError(error) && baseDelayMs > 0) {
            await sleep(baseDelayMs * (attempt + 1));
          }
        }
      }
    }
    throw new Error(`Could not fetch TDX verification collateral: ${sanitizeVerifierError(lastError?.message || lastError)}`);
  };

  return async (quoteBytes) => {
    const cacheKey = cacheDir ? tdxCollateralCacheKey(quoteBytes) : null;
    const nowSec = Math.floor(now() / 1000);

    if (cacheDir && cacheKey) {
      const cachedCollateral = await readCacheEntry(cacheDir, cacheKey, ttlMs, now);
      if (cachedCollateral) {
        try {
          const verified = verifyImpl(quoteBytes, cachedCollateral, nowSec);
          if (verified && verified.status === 'UpToDate') {
            return verified;
          }
        } catch {
          // Cached collateral may be stale after a CRL/TCB rotation; fall through to live fetch.
        }
      }
    }

    const collateral = await fetchLiveCollateral(quoteBytes);
    const verified = verifyImpl(quoteBytes, collateral, Math.floor(now() / 1000));
    if (cacheDir && cacheKey && verified && verified.status === 'UpToDate') {
      await writeCacheEntry(cacheDir, cacheKey, collateral, now);
    }
    return verified;
  };
}

/**
 * Create a cached, retrying fetch wrapper for NVIDIA NRAS JWKS endpoints.
 * Callers that fail signature/kid checks while `usedCache()` is true should
 * call `forceRefresh()` and retry once against live NVIDIA NRAS.
 */
export function createCachedNrasFetch({
  cacheDir = null,
  ttlMs = DEFAULT_COLLATERAL_TTL_MS,
  now = () => Date.now(),
  fetchImpl = fetch,
  retries = 2,
  baseDelayMs = 350,
  timeoutMs = DEFAULT_FETCH_TIMEOUT_MS
} = {}) {
  let bypassCache = false;
  let servedFromCache = false;

  const wrappedFetch = async (input, init = {}) => {
    const targetURL = input instanceof URL ? input : new URL(String(input));
    const cacheKey = cacheDir
      ? `nras-jwks-${createHash('sha256').update(targetURL.href).digest('hex').slice(0, 32)}.json`
      : null;

    if (cacheDir && cacheKey && !bypassCache) {
      const cachedBody = await readCacheEntry(cacheDir, cacheKey, ttlMs, now);
      if (cachedBody && Array.isArray(cachedBody.keys) && cachedBody.keys.length > 0) {
        servedFromCache = true;
        return new Response(JSON.stringify(cachedBody), {
          status: 200,
          headers: { 'content-type': 'application/json' }
        });
      }
    }

    servedFromCache = false;
    const response = await fetchWithRetry(targetURL, init, { fetchImpl, retries, baseDelayMs, timeoutMs });
    if (!response.ok) return response;

    const text = await response.text();
    if (cacheDir && cacheKey) {
      try {
        const parsed = JSON.parse(text);
        if (parsed && Array.isArray(parsed.keys) && parsed.keys.length > 0) {
          await writeCacheEntry(cacheDir, cacheKey, parsed, now);
        }
      } catch { /* let caller handle malformed JSON */ }
    }
    return new Response(text, {
      status: response.status,
      headers: { 'content-type': response.headers.get('content-type') || 'application/json' }
    });
  };

  return {
    fetchImpl: wrappedFetch,
    usedCache: () => servedFromCache,
    forceRefresh: () => {
      bypassCache = true;
      servedFromCache = false;
    }
  };
}
