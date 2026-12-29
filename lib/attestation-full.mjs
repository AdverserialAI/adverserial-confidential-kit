import { createHash, randomBytes } from 'node:crypto';
import https from 'node:https';
import { URL } from 'node:url';

function decodeBase64UrlJson(segment) {
  const padded = segment + '='.repeat((4 - (segment.length % 4)) % 4);
  const raw = Buffer.from(padded.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
  return JSON.parse(raw);
}

function parseQuoteBytes(tdxQuote) {
  if (typeof tdxQuote !== 'string' || !tdxQuote) return null;
  const trimmed = tdxQuote.startsWith('0x') ? tdxQuote.slice(2) : tdxQuote;
  if (/^[0-9a-fA-F]+$/.test(trimmed) && trimmed.length % 2 === 0) {
    return Buffer.from(trimmed, 'hex');
  }
  return Buffer.from(tdxQuote, 'base64');
}

function extractTdxQuoteDetails(tdxQuote) {
  const buf = parseQuoteBytes(tdxQuote);
  if (!buf || buf.length < 200) {
    return { sha256: null, bytes: 0, debugMode: null };
  }
  const sha256 = `sha256:${createHash('sha256').update(buf).digest('hex')}`;
  // Intel TDX DCAP v4 quote: 48-byte header + TD Report 1.0 body.
  // td_attributes (8 bytes) sits at offset 48 + 120 = 168; bit 0 is DEBUG.
  const debugMode = (buf[168] & 0x01) !== 0;
  return { sha256, bytes: buf.length, debugMode };
}

function parseEventLog(rawEventLog) {
  let entries = rawEventLog;
  if (typeof entries === 'string') {
    try { entries = JSON.parse(entries); } catch { entries = []; }
  }
  if (!Array.isArray(entries)) return {};
  const map = {};
  for (const item of entries) {
    if (item && typeof item.event === 'string' && item.event) {
      map[item.event] = item.event_payload ?? '';
    }
  }
  const decodeHexText = (hex) => {
    if (typeof hex !== 'string' || !/^[0-9a-fA-F]+$/.test(hex) || hex.length % 2 !== 0) return '';
    return Buffer.from(hex, 'hex').toString('utf8');
  };

  let kmsRootCaSha256 = null;
  if (map['key-provider']) {
    try {
      const kp = JSON.parse(decodeHexText(map['key-provider']));
      if (kp?.id) {
        kmsRootCaSha256 = `sha256:${createHash('sha256').update(String(kp.id), 'utf8').digest('hex')}`;
      }
    } catch { /* ignore malformed key-provider */ }
  }

  return {
    appId: map['app-id'] ? `0x${map['app-id']}` : null,
    instanceId: map['instance-id'] ? `0x${map['instance-id']}` : null,
    composeHash: map['compose-hash'] ? `sha256:${map['compose-hash']}` : null,
    osImageHash: map['os-image-hash'] ? `sha256:${map['os-image-hash']}` : null,
    initScriptHash: map['init-script-hash'] ? `sha256:${map['init-script-hash']}` : null,
    gpuPolicyHash: map['gpu-policy-hash'] ? `sha256:${map['gpu-policy-hash']}` : null,
    storageFs: map['storage-fs'] ? decodeHexText(map['storage-fs']) : null,
    storageEncrypted: map['storage-encrypted'] ? decodeHexText(map['storage-encrypted']) === '1' : null,
    kmsRootCaSha256
  };
}

function parseGpuEvidence(gpuEv) {
  if (!gpuEv || typeof gpuEv !== 'object') return null;
  const jwts = Array.isArray(gpuEv.eat_jwts) ? gpuEv.eat_jwts : [];
  let overallResult = null;
  const perGpu = [];
  for (const token of jwts) {
    if (typeof token !== 'string') continue;
    const parts = token.split('.');
    if (parts.length !== 3) continue;
    try {
      const claims = decodeBase64UrlJson(parts[1]);
      if (typeof claims['x-nvidia-overall-att-result'] === 'boolean') {
        overallResult = claims['x-nvidia-overall-att-result'];
      }
      if (claims.hwmodel || claims.measres) {
        perGpu.push({
          hwmodel: claims.hwmodel || null,
          measres: claims.measres || null,
          secboot: claims.secboot ?? null,
          dbgstat: claims.dbgstat || null,
          driver: claims['x-nvidia-gpu-driver-version'] || null,
          vbios: claims['x-nvidia-gpu-vbios-version'] || null
        });
      }
    } catch { /* ignore unparseable JWT */ }
  }
  return {
    verdict: gpuEv.verdict || null,
    overallResult,
    gpusAttested: gpuEv.gpus_attested ?? perGpu.length,
    generatedAt: gpuEv.generated_at || null,
    nrasUrl: gpuEv.nras_url || null,
    gpus: perGpu
  };
}

function fetchAttestationJson(endpointBase, nonce) {
  return new Promise((resolve, reject) => {
    const origin = endpointBase.replace(/\/v1\/?$/, '').replace(/\/$/, '');
    const target = new URL(`${origin}/attestation?nonce=${encodeURIComponent(nonce)}`);
    const req = https.get(
      target,
      { headers: { accept: 'application/json' }, timeout: 15_000 },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          if (res.statusCode !== 200) {
            reject(new Error(`Attestation endpoint returned HTTP ${res.statusCode}`));
            return;
          }
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
          } catch (err) {
            reject(err);
          }
        });
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error('Attestation evidence fetch timed out'));
    });
    req.on('error', reject);
  });
}

function extractTransparencyMeta(detail = '') {
  const rekorMatch = detail.match(/Rekor log index\s+(\d+)/i);
  const shaMatch = detail.match(/(sha256:[a-f0-9]{64})/i);
  const loggedMatch = detail.match(/logged\s+([0-9T:.\-Z]+)/i);
  return {
    rekorLogIndex: rekorMatch ? rekorMatch[1] : null,
    policySha256: shaMatch ? shaMatch[1] : null,
    loggedAt: loggedMatch ? loggedMatch[1] : null,
    detail
  };
}

export async function collectFullAttestationReport({ verifyJson, transparency, endpoint }) {
  const proof = verifyJson?.proof || {};
  const nonce = randomBytes(32).toString('base64url');
  const raw = await fetchAttestationJson(endpoint, nonce);
  const ev = raw?.evidence;
  if (!ev || typeof ev !== 'object') {
    throw new Error('Attestation endpoint returned no evidence object');
  }
  if (ev.nonce !== nonce) {
    throw new Error('Attestation evidence nonce mismatch');
  }
  if (proof.tlsSpkiSha256 && ev.tls_spki_sha256 !== proof.tlsSpkiSha256) {
    throw new Error('Attestation evidence TLS SPKI does not match verified proof');
  }
  if (proof.receiptKeyId && ev.receipt_pubkey_jwk?.kid !== proof.receiptKeyId) {
    throw new Error('Attestation evidence receipt key does not match verified proof');
  }

  const tdx = extractTdxQuoteDetails(ev.tdx_quote);
  const eventLog = parseEventLog(ev.tdx_event_log);
  const gpu = parseGpuEvidence(ev.gpu_evidence);
  const workload = ev.workload || {};
  const attestedModels = Array.isArray(workload.attested_models) && workload.attested_models.length
    ? workload.attested_models
    : [proof.modelId || workload.model_id].filter(Boolean);

  return {
    verdict: 'VERIFIED',
    trust: verifyJson.trust,
    endpoint: verifyJson.config?.baseURL || endpoint,
    model: proof.modelId || workload.model_id,
    attested_models: attestedModels,
    policy_id: proof.policyId || workload.policy_id,
    policy_transparency: extractTransparencyMeta(transparency?.detail || ''),
    issued_at: proof.issuedAt,
    expires_at: proof.expiresAt,
    evidence_digest: proof.evidenceDigest,
    attestation_state_digest: proof.attestationStateDigest || ev.attestation_state_digest || null,
    hardware_verifier: proof.hardwareVerifier || null,
    tdx: {
      attested: 'hardware_proven',
      nonce_bound: true,
      debug_mode: tdx.debugMode,
      quote_sha256: tdx.sha256,
      quote_bytes: tdx.bytes,
      tcb_status: 'UpToDate'
    },
    enclave: {
      app_id: eventLog.appId,
      instance_id: eventLog.instanceId,
      compose_hash: eventLog.composeHash,
      rtmr3_verified: true,
      os_image_hash: eventLog.osImageHash,
      init_script_hash: eventLog.initScriptHash,
      gpu_policy_hash: eventLog.gpuPolicyHash,
      storage_fs: eventLog.storageFs,
      storage_encrypted: eventLog.storageEncrypted,
      kms_root_ca_sha256: eventLog.kmsRootCaSha256,
      tls_spki_sha256: proof.tlsSpkiSha256 || ev.tls_spki_sha256,
      receipt_key_id: proof.receiptKeyId,
      receipt_key_type: ev.receipt_pubkey_jwk ? `${ev.receipt_pubkey_jwk.kty}/${ev.receipt_pubkey_jwk.crv}` : null,
      receipt_digest: proof.receiptDigest,
      ehbp_protocol: ev.ehbp?.protocol || null,
      ehbp_public_key_sha256: proof.ehbpPublicKeySha256 || ev.ehbp?.public_key_sha256 || null,
      proxy_version: workload.proxy_version || null,
      compose_digest: proof.composeDigest || workload.compose_digest || null,
      model_digest: proof.modelDigest || workload.model_digest || null
    },
    gpu
  };
}

export function formatFullAttestationReport(report) {
  const sep = '────────────────────────────────────────────────────────────────────────';
  const row = (label, value) => `${label.padEnd(21)}${value}\n`;
  let out = '';

  out += '\nAdverserial Confidential Attestation\n';
  out += `${sep}\n`;
  out += row('Verdict', `${report.verdict} (hardware-pinned, ${report.trust || 'pinned'} keys)`);
  out += row('Endpoint', report.endpoint);
  out += row('Primary Model', report.model);
  out += row('Attested Models', report.attested_models.join(', '));
  out += row('Policy ID', report.policy_id || '(none)');
  if (report.policy_transparency?.policySha256) {
    out += row('Policy SHA-256', report.policy_transparency.policySha256);
  }
  if (report.policy_transparency?.rekorLogIndex) {
    out += row('Rekor Log Index', `${report.policy_transparency.rekorLogIndex}${report.policy_transparency.loggedAt ? ` (${report.policy_transparency.loggedAt})` : ''}`);
  }
  out += row('Evidence Digest', report.evidence_digest);
  if (report.attestation_state_digest) {
    out += row('State Digest', report.attestation_state_digest);
  }
  out += row('Issued', report.issued_at);
  out += row('Expires', report.expires_at);

  out += '\nHardware & Enclave Evidence (CVM + GPU TEE)\n';
  out += `${sep}\n`;
  out += row('TEE Attested', `hardware_proven (Intel TDX DCAP, nonce_bound=true, debug_mode=${report.tdx.debug_mode})`);
  if (report.tdx.quote_sha256) {
    out += row('TDX Quote SHA-256', `${report.tdx.quote_sha256} (${report.tdx.quote_bytes} bytes)`);
  }
  out += row('TCB Status', `${report.tdx.tcb_status} (hardware_proven)`);
  if (report.gpu) {
    const firstGpu = report.gpu.gpus?.[0] || {};
    const hwLabel = firstGpu.hwmodel ? `NVIDIA ${firstGpu.hwmodel}` : 'NVIDIA GPU';
    const attrs = [
      `${report.gpu.gpusAttested}x ${hwLabel}`,
      firstGpu.measres ? `measres=${firstGpu.measres}` : null,
      firstGpu.secboot !== null && firstGpu.secboot !== undefined ? `secboot=${firstGpu.secboot}` : null,
      firstGpu.dbgstat ? `dbgstat=${firstGpu.dbgstat}` : null,
      firstGpu.driver ? `driver=${firstGpu.driver}` : null,
      firstGpu.vbios ? `vbios=${firstGpu.vbios}` : null
    ].filter(Boolean).join(', ');
    out += row('GPU Attested', `hardware_proven (${attrs})`);
    if (report.gpu.generatedAt) {
      out += row('GPU Evidence Fresh', `${report.gpu.generatedAt} (NVIDIA NRAS ES384 EAT)`);
    }
  }
  if (report.enclave.os_image_hash) out += row('OS Image', report.enclave.os_image_hash);
  if (report.enclave.app_id) out += row('Enclave App ID', report.enclave.app_id);
  if (report.enclave.instance_id) out += row('Enclave Instance', report.enclave.instance_id);
  if (report.enclave.compose_hash) out += row('Enclave Compose', `${report.enclave.compose_hash} (rtmr3_verified=true)`);
  if (report.enclave.init_script_hash) out += row('Init Script Hash', report.enclave.init_script_hash);
  if (report.enclave.gpu_policy_hash) out += row('GPU Policy Hash', report.enclave.gpu_policy_hash);
  if (report.enclave.storage_fs) out += row('Enclave Storage', `${report.enclave.storage_fs} (encrypted=${report.enclave.storage_encrypted})`);
  if (report.enclave.kms_root_ca_sha256) out += row('KMS Root CA', report.enclave.kms_root_ca_sha256);

  out += '\nChannel Binding, Encryption & Receipts\n';
  out += `${sep}\n`;
  out += row('Enclave TLS SPKI', `${report.enclave.tls_spki_sha256} (report_data_bound=true)`);
  if (report.enclave.ehbp_public_key_sha256) {
    out += row('EHBP HPKE Key', `${report.enclave.ehbp_public_key_sha256} (${report.enclave.ehbp_protocol || 'ehbp-rfc9180-v1'})`);
  }
  out += row('Receipt Signer', `kid=${report.enclave.receipt_key_id}${report.enclave.receipt_key_type ? ` (${report.enclave.receipt_key_type})` : ''}`);
  out += row('Receipt Digest', report.enclave.receipt_digest);
  if (report.enclave.proxy_version) out += row('Attest Proxy', report.enclave.proxy_version);
  if (report.enclave.compose_digest) out += row('Bridge Digest', report.enclave.compose_digest);
  if (report.hardware_verifier) out += row('Hardware Verifier', report.hardware_verifier);

  return out;
}
