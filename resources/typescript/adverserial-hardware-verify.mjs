#!/usr/bin/env node
/**
 * adverserial-hardware-verify — standalone hardware-evidence verifier command.
 *
 * Contract (plugins/shared hardware.ts): read one JSON request from stdin
 * ({evidence, nonce, expectedModelId, expectedEndpoint?}), write one JSON
 * result to stdout ({"verified":true,"verifier":"...","tee":"...","gpu":"..."}).
 * Exit non-zero and print nothing to stdout on any rejection.
 *
 * Uses the SDK's built-in TDX verifier (@phala/dcap-qvl against Intel
 * collateral, with local signed-collateral caching, transient retries, and
 * Intel PCS fallback) and the NVIDIA NRAS detached-EAT bundle verifier
 * (NVIDIA's public JWKS, cached with automatic live refresh on key rotation).
 * ADVERSERIAL_MIN_GPU_COUNT overrides the default minimum of 8 for
 * non-production endpoints; for https://api.adverserial.ai the minimum and
 * all TDX measurements come from the published policy.
 */
import { join } from 'node:path';

let verifyPhalaTDXEvidence, verifyNVIDIAEvidence, validateRuntimePolicy;
let createCachedTDXQuoteVerifier, createCachedNrasFetch, sanitizeVerifierError;
try {
  ({ verifyPhalaTDXEvidence, verifyNVIDIAEvidence, validateRuntimePolicy } = await import('./dist/index.js'));
  ({ createCachedTDXQuoteVerifier, createCachedNrasFetch, sanitizeVerifierError } = await import('../../lib/verifier-cache.mjs'));
} catch {
  process.stderr.write('ACK hardware-verifier runtime is incomplete. Reinstall ACK with npm install -g github:AdverserialAI/adverserial-confidential-kit. For a linked source checkout, run npm ci in that checkout.\n');
  process.exit(1);
}
if (process.argv.includes('--check-runtime')) {
  process.stdout.write('ACK hardware-verifier runtime ready\n');
  process.exit(0);
}

const readStdin = async () => {
	const chunks = [];
	for await (const chunk of process.stdin) chunks.push(chunk);
	return Buffer.concat(chunks).toString('utf8');
};

const fail = (message) => {
	process.stderr.write(`${sanitizeVerifierError(message)}\n`);
	process.exit(1);
};

let input;
try {
	input = JSON.parse(await readStdin());
} catch {
	fail('invalid verifier request JSON');
}
if (!input || typeof input !== 'object' || Array.isArray(input)) fail('verifier request must be an object');

const minimumGPUCount = Number.parseInt(process.env.ADVERSERIAL_MIN_GPU_COUNT || '8', 10);
if (!Number.isInteger(minimumGPUCount) || minimumGPUCount < 1) fail('ADVERSERIAL_MIN_GPU_COUNT must be a positive integer');

try {
	const { fetchSignedPolicy, defaultStateDir, transparencyMode } = await import('../../lib/policy-transparency.mjs');
	const stateDir = defaultStateDir(process.env);
	const cacheDir = process.env.ADVERSERIAL_VERIFIER_CACHE === '0' ? null : join(stateDir, 'verifier-cache');

	let policy;
  if ((input.expectedEndpoint ?? input.endpoint) === 'https://api.adverserial.ai') {
    // Signature, transparency-log inclusion, publishing identity and rollback
    // are checked before the policy is used (lib/policy-transparency.mjs).
    const published = await fetchSignedPolicy({
      url: 'https://verify.adverserial.ai/policies/production.json',
      stateDir,
      mode: transparencyMode(process.env)
    });
    for (const warning of published.warnings) process.stderr.write(`adverserial-hardware-verify: warning: ${warning}\n`);
    policy = validateRuntimePolicy(published.policy, input.expectedModelId ?? input.model);
    const w = input.evidence?.workload;
    if (w?.compose_digest !== policy.deployment_configuration_digest || w?.proxy_version !== policy.proxy_version || w?.model_digest !== policy.model_artifact_digest || input.evidence?.tls_spki_sha256 !== policy.tls_spki_sha256) fail('Hardware evidence workload does not match approved policy');
  }

	const verifyQuote = createCachedTDXQuoteVerifier({ cacheDir });
	const nras = createCachedNrasFetch({ cacheDir });

	const tdx = await verifyPhalaTDXEvidence(
		{
			evidence: input.evidence,
			nonce: input.nonce,
			expectedModelId: input.expectedModelId ?? input.model,
			expectedEndpoint: input.expectedEndpoint ?? input.endpoint,
			expectedTDXPolicy: policy?.tdx ?? input.expectedTDXPolicy
		},
		{ verifyQuote }
	);

	const gpuOptions = {
		minimumGPUCount: policy?.allowed_runtime.minimum_gpu_count ?? minimumGPUCount,
		fetchImpl: nras.fetchImpl
	};
	let gpu;
	try {
		gpu = await verifyNVIDIAEvidence(input.evidence, gpuOptions);
	} catch (error) {
		if (!nras.usedCache()) throw error;
		// Cached NVIDIA JWKS may predate a key rotation; refetch live once before failing closed.
		nras.forceRefresh();
		gpu = await verifyNVIDIAEvidence(input.evidence, gpuOptions);
	}

	if (!tdx?.verified || !gpu?.verified) fail('hardware evidence rejected');
	process.stdout.write(JSON.stringify({
		verified: true,
		verifier: `${tdx.verifier}+${gpu.verifier}`,
		tee: tdx.tee,
		gpu: `NVIDIA NRAS (${gpu.gpuCount} GPUs)`
	}) + '\n');
} catch (error) {
	fail(error instanceof Error ? error.message : 'hardware evidence rejected');
}
