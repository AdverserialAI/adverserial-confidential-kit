import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, rm, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import {
  createCachedNrasFetch,
  createCachedTDXQuoteVerifier,
  fetchWithRetry,
  sanitizeVerifierError
} from '../lib/verifier-cache.mjs';
import { fetchSignedPolicy } from '../lib/policy-transparency.mjs';

test('TDX collateral cache avoids repeat network fetches and self-heals on stale/failing cache', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ack-vcache-'));
  try {
    let fetches = 0;
    let verifyCalls = 0;
    let failFirstCachedVerify = false;
    const quote = new Uint8Array(128).fill(7);

    const verifyQuote = createCachedTDXQuoteVerifier({
      cacheDir: dir,
      retries: 0,
      baseDelayMs: 0,
      getCollateralImpl: async (url) => {
        fetches += 1;
        return { url, generation: fetches };
      },
      verifyImpl: (_q, collateral) => {
        verifyCalls += 1;
        if (failFirstCachedVerify && collateral.generation === 1) {
          failFirstCachedVerify = false;
          throw new Error('CRL expired');
        }
        return { status: 'UpToDate', collateral };
      }
    });

    const first = await verifyQuote(quote);
    assert.equal(first.status, 'UpToDate');
    assert.equal(fetches, 1);

    // Second run uses cached collateral — zero network fetches.
    const second = await verifyQuote(quote);
    assert.equal(second.status, 'UpToDate');
    assert.equal(fetches, 1);
    assert.equal(verifyCalls, 2);

    // If cached collateral fails verification (e.g. CRL rotation), automatically refetches live.
    failFirstCachedVerify = true;
    const third = await verifyQuote(quote);
    assert.equal(third.status, 'UpToDate');
    assert.equal(third.collateral.generation, 2);
    assert.equal(fetches, 2);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('TDX collateral fetch falls back from primary PCCS to Intel official PCS on transient failure', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ack-vcache-fb-'));
  try {
    const seenUrls = [];
    const quote = new Uint8Array(128).fill(9);
    const verifyQuote = createCachedTDXQuoteVerifier({
      cacheDir: dir,
      retries: 1,
      baseDelayMs: 0,
      getCollateralImpl: async (url) => {
        seenUrls.push(url);
        if (url.includes('pccs.phala.network')) {
          throw new Error('Failed to fetch TCB info: 503');
        }
        return { source: 'intel-pcs' };
      },
      verifyImpl: (_q, collateral) => ({ status: 'UpToDate', collateral })
    });

    const result = await verifyQuote(quote);
    assert.equal(result.status, 'UpToDate');
    assert.equal(result.collateral.source, 'intel-pcs');
    assert.ok(seenUrls.some((u) => u.includes('pccs.phala.network')));
    assert.ok(seenUrls.some((u) => u.includes('api.trustedservices.intel.com')));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('NVIDIA NRAS JWKS cache retries transient 503, caches keys, and supports forceRefresh on rotation', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ack-vcache-nras-'));
  try {
    let calls = 0;
    const mockFetch = async () => {
      calls += 1;
      if (calls === 1) return new Response('upstream error', { status: 503 });
      const kid = calls === 2 ? 'key-v1' : 'key-v2';
      return new Response(JSON.stringify({ keys: [{ kid, kty: 'EC', crv: 'P-384' }] }), {
        status: 200,
        headers: { 'content-type': 'application/json' }
      });
    };

    const nras = createCachedNrasFetch({ cacheDir: dir, fetchImpl: mockFetch, retries: 2, baseDelayMs: 0 });
    const r1 = await nras.fetchImpl(new URL('https://nras.attestation.nvidia.com/.well-known/jwks.json'));
    assert.equal(r1.ok, true);
    assert.equal(nras.usedCache(), false);
    assert.equal((await r1.json()).keys[0].kid, 'key-v1');
    assert.equal(calls, 2); // 1 transient 503 + 1 success

    // Second fetch served from cache (no network call).
    const r2 = await nras.fetchImpl(new URL('https://nras.attestation.nvidia.com/.well-known/jwks.json'));
    assert.equal(nras.usedCache(), true);
    assert.equal((await r2.json()).keys[0].kid, 'key-v1');
    assert.equal(calls, 2);

    // Key rotation: forceRefresh bypasses cache and updates it.
    nras.forceRefresh();
    const r3 = await nras.fetchImpl(new URL('https://nras.attestation.nvidia.com/.well-known/jwks.json'));
    assert.equal(nras.usedCache(), false);
    assert.equal((await r3.json()).keys[0].kid, 'key-v2');
    assert.equal(calls, 3);

    const dirInfo = await stat(dir);
    assert.equal(dirInfo.isDirectory(), true);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('fetchWithRetry does not retry non-transient 404 errors', async () => {
  let calls = 0;
  const res = await fetchWithRetry('https://example.invalid/jwks.json', {}, {
    fetchImpl: async () => {
      calls += 1;
      return new Response('missing', { status: 404 });
    },
    retries: 2,
    baseDelayMs: 0
  });
  assert.equal(res.status, 404);
  assert.equal(calls, 1);
});

test('fetchSignedPolicy retries transient 503 when retries are enabled', async () => {
  let policyCalls = 0;
  const doc = { status: 'active', model_id: 'adverserial/cyberseek', receipt_keys: { k: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' } } };
  const result = await fetchSignedPolicy({
    url: 'https://verify.adverserial.ai/policies/production.json',
    mode: 'warn',
    retries: 2,
    retryDelayMs: 0,
    fetchImpl: async (url) => {
      if (String(url).endsWith('.sigstore.json')) {
        return { ok: false, status: 404, arrayBuffer: async () => new ArrayBuffer(0) };
      }
      policyCalls += 1;
      if (policyCalls === 1) {
        return { ok: false, status: 503, arrayBuffer: async () => new ArrayBuffer(0) };
      }
      const bytes = Buffer.from(JSON.stringify(doc));
      return { ok: true, status: 200, arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.length) };
    }
  });
  assert.equal(policyCalls, 2);
  assert.equal(result.policy.model_id, 'adverserial/cyberseek');
});

test('sanitizeVerifierError neutralizes provider hostnames and control characters', () => {
  const out = sanitizeVerifierError('Failed to fetch https://pccs.phala.network/tdx/certification/v4/tcb: 503\nline2');
  assert.doesNotMatch(out, /phala/i);
  assert.match(out, /TDX collateral endpoint/);
  assert.doesNotMatch(out, /\n/);
});
