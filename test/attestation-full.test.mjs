import test from 'node:test';
import assert from 'node:assert/strict';
import { formatFullAttestationReport } from '../lib/attestation-full.mjs';

test('formatFullAttestationReport renders all hardware, enclave, GPU, KMS, and multi-model fields', () => {
  const rendered = formatFullAttestationReport({
    verdict: 'VERIFIED',
    trust: 'pinned',
    endpoint: 'https://api.adverserial.ai/v1',
    model: 'adverserial/cyberseek',
    attested_models: ['adverserial/cyberseek', 'adverserial/cyberglm', 'adverserial/cyberkimi'],
    policy_id: 'adverserial-policy/cyberseek',
    policy_transparency: {
      rekorLogIndex: '4596120710',
      policySha256: 'sha256:66ef10c6441b17070c5bb62c58d25882fabe7803828ba948a3cc84e918cc0051',
      loggedAt: '2026-12-27T11:47:37.000Z'
    },
    issued_at: '2026-12-27T12:00:00.000Z',
    expires_at: '2026-12-27T12:05:00.000Z',
    evidence_digest: 'sha256:abc',
    attestation_state_digest: 'sha256:state',
    hardware_verifier: '@phala/dcap-qvl@0.6.5+rtmr3-policy-v1+nras-eat-jwks-es384',
    tdx: {
      attested: 'hardware_proven',
      nonce_bound: true,
      debug_mode: false,
      quote_sha256: 'sha256:acd61285',
      quote_bytes: 5010,
      tcb_status: 'UpToDate'
    },
    enclave: {
      app_id: '0x5000ed44ddd89ccf6d54225783ba87270df81d1f',
      instance_id: '0x00b27591',
      compose_hash: 'sha256:fbadc61b',
      rtmr3_verified: true,
      os_image_hash: 'sha256:e6cd2f2d',
      init_script_hash: 'sha256:31bdb7e7',
      gpu_policy_hash: 'sha256:44136fa3',
      storage_fs: 'zfs',
      storage_encrypted: true,
      kms_root_ca_sha256: 'sha256:ad45c1a8',
      tls_spki_sha256: 'sha256:yvdE3Pld',
      receipt_key_id: 'dnsD-vFP',
      receipt_key_type: 'EC/P-256',
      receipt_digest: 'sha256:rcpt',
      ehbp_protocol: 'ehbp-rfc9180-v1',
      ehbp_public_key_sha256: 'sha256:_3EYghBE',
      proxy_version: 'v0.1.0-rc.34',
      compose_digest: 'sha256:beaf0eb6'
    },
    gpu: {
      verdict: 'successful',
      overallResult: true,
      gpusAttested: 2,
      generatedAt: '2026-12-27T12:00:00Z',
      gpus: [{ hwmodel: 'GB110', measres: 'success', secboot: true, dbgstat: 'disabled', driver: '595.91.07', vbios: '97.10.64.00.0C' }]
    }
  });

  for (const needle of [
    'VERIFIED (hardware-pinned, pinned keys)',
    'adverserial/cyberseek, adverserial/cyberglm, adverserial/cyberkimi',
    '4596120710',
    'TDX Quote SHA-256',
    'debug_mode=false',
    '2x NVIDIA GB110, measres=success, secboot=true, dbgstat=disabled',
    'Enclave App ID',
    'Enclave Compose',
    'rtmr3_verified=true',
    'KMS Root CA',
    'EHBP HPKE Key',
    'v0.1.0-rc.34'
  ]) {
    assert.ok(rendered.includes(needle), `expected output to include ${needle}`);
  }
});
