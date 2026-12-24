/**
 * Q-Migrate / MSE-1 — offline, dependency-free core (ES module).
 *
 * Pure JavaScript FIPS 180-4 SHA-256, canonical QMR v2 TLV encoding,
 * MSE-1 predicate, and the normative lifecycle state machine.
 *
 * No external dependencies, no crypto.subtle: works from file:// and Node .mjs.
 * Specification: specification/qmr-format.md, mse-1.md, state-machine.md.
 * Reference semantics: prototype/qmigrate/mse.py.
 */

// ---------------------------------------------------------------------------
// Pure-JS SHA-256 (FIPS 180-4)
// ---------------------------------------------------------------------------

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const HEX = '0123456789abcdef';

function rotr(x, n) {
  return (x >>> n) | (x << (32 - n));
}

function utf8Bytes(str) {
  const out = [];
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c < 0x80) {
      out.push(c);
    } else if (c < 0x800) {
      out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
    } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
      const lo = str.charCodeAt(++i);
      const cp = 0x10000 + (((c - 0xd800) << 10) | (lo - 0xdc00));
      out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f),
        0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    } else {
      out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
  }
  return new Uint8Array(out);
}

function toBytes(input) {
  if (typeof input === 'string') return utf8Bytes(input);
  if (input instanceof Uint8Array) return input;
  if (Array.isArray(input)) return Uint8Array.from(input);
  throw new TypeError('sha256Bytes expects a string, Uint8Array, or byte array');
}

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += HEX[bytes[i] >>> 4] + HEX[bytes[i] & 15];
  }
  return out;
}

function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error(`invalid hex string: ${String(hex).slice(0, 32)}`);
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  }
  return out;
}

/** FIPS 180-4 SHA-256 returning raw 32 bytes. */
function sha256Bytes(input) {
  const data = toBytes(input);
  const bitLen = data.length * 8;
  const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(data);
  buf[data.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, i) => ov.setUint32(i * 4, v, false));
  return out;
}

/** FIPS 180-4 SHA-256 returning lowercase hex. */
function sha256Hex(input) {
  return bytesToHex(sha256Bytes(input));
}

/** Byte-wise hex reversal: internal byte order <-> RPC display hex. */
function reverseHex(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error('reverseHex expects an even-length hex string');
  }
  let out = '';
  for (let i = hex.length - 2; i >= 0; i -= 2) {
    out += hex.slice(i, i + 2);
  }
  return out.toLowerCase();
}

// ---------------------------------------------------------------------------
// QMR v2 canonical TLV encoding (specification/qmr-format.md)
// ---------------------------------------------------------------------------

const QMR_FIELDS = Object.freeze([
  { id: 0x01, name: 'version', type: 'u8', size: 1, label: 'Format version (must be 2)' },
  { id: 0x02, name: 'genesis_hash', type: 'hash32', size: 32, label: 'Chain genesis (internal order)' },
  { id: 0x03, name: 'source_txid', type: 'hash32', size: 32, label: 'Source outpoint txid (internal)' },
  { id: 0x04, name: 'source_vout', type: 'u32', size: 4, label: 'Source output index' },
  { id: 0x05, name: 'destination_commitment', type: 'hash32', size: 32, label: 'SHA256("QMDEST1"||...)' },
  { id: 0x06, name: 'policy_id', type: 'ascii', size: null, label: 'Destination authorization policy' },
  { id: 0x07, name: 'algo_id', type: 'ascii', size: null, label: 'Registry PQ algorithm id' },
  { id: 0x08, name: 'algo_version', type: 'u16', size: 2, label: 'Pinned parameter version' },
  { id: 0x09, name: 'txid', type: 'hash32', size: 32, label: 'Migration transaction id (internal)' },
  { id: 0x0A, name: 'block_height', type: 'u32', size: 4, label: 'Confirmation height' },
  { id: 0x0B, name: 'confirm_block_hash', type: 'hash32', size: 32, label: 'Observed confirming block (internal)' },
]);

function encodeFieldValue(def, value) {
  switch (def.type) {
    case 'u8': {
      if (!Number.isInteger(value) || value < 0 || value > 0xff) {
        throw new Error(`QMR field ${def.name}: expected u8, got ${value}`);
      }
      return new Uint8Array([value]);
    }
    case 'u16': {
      if (!Number.isInteger(value) || value < 0 || value > 0xffff) {
        throw new Error(`QMR field ${def.name}: expected u16, got ${value}`);
      }
      return new Uint8Array([(value >>> 8) & 0xff, value & 0xff]);
    }
    case 'u32': {
      if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
        throw new Error(`QMR field ${def.name}: expected u32, got ${value}`);
      }
      return new Uint8Array([(value >>> 24) & 0xff, (value >>> 16) & 0xff,
        (value >>> 8) & 0xff, value & 0xff]);
    }
    case 'hash32': {
      if (typeof value !== 'string' || !/^[0-9a-fA-F]{64}$/.test(value)) {
        throw new Error(`QMR field ${def.name}: expected 64-char hex (32 bytes)`);
      }
      return hexToBytes(value);
    }
    case 'ascii': {
      if (typeof value !== 'string' || !/^[\x20-\x7e]*$/.test(value)) {
        throw new Error(`QMR field ${def.name}: expected printable ASCII`);
      }
      return utf8Bytes(value);
    }
    default:
      throw new Error(`unknown QMR field type ${def.type}`);
  }
}

/** Canonical TLV bytes for QMR v2: fields 0x01..0x0B in fixed order, u16be length. */
function qmrTLVBytes(fields) {
  const known = new Set(QMR_FIELDS.map(d => d.name));
  for (const key of Object.keys(fields)) {
    if (!known.has(key)) throw new Error(`unknown QMR field id/name: ${key} (fail closed)`);
  }
  const parts = [];
  for (const def of QMR_FIELDS) {
    if (!Object.prototype.hasOwnProperty.call(fields, def.name)) {
      throw new Error(`missing QMR field 0x${def.id.toString(16).padStart(2, '0')} (${def.name})`);
    }
    const value = encodeFieldValue(def, fields[def.name]);
    if (value.length > 0xffff) throw new Error(`QMR field ${def.name} too long`);
    parts.push(new Uint8Array([def.id, (value.length >>> 8) & 0xff, value.length & 0xff]), value);
  }
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

/** Canonical QMR v2 encoding as lowercase hex. */
function canonicalEncodeQMR(fields) {
  return bytesToHex(qmrTLVBytes(fields));
}

/** QMRHash = SHA256(domain || CanonicalEncode(E)), domain defaults to "QMR2". */
function qmrHash(fields, domain = 'QMR2') {
  const tag = utf8Bytes(domain);
  const body = qmrTLVBytes(fields);
  const preimage = new Uint8Array(tag.length + body.length);
  preimage.set(tag, 0);
  preimage.set(body, tag.length);
  return bytesToHex(sha256Bytes(preimage));
}

/** TLV breakdown rows for the demo's canonical encoding table. */
function qmrFieldRows(fields) {
  return QMR_FIELDS.map(def => {
    const value = encodeFieldValue(def, fields[def.name]);
    return {
      id: '0x' + def.id.toString(16).toUpperCase().padStart(2, '0'),
      name: def.name,
      type: def.type,
      label: def.label,
      length: value.length,
      value: bytesToHex(value),
      display: def.type === 'ascii' ? fields[def.name] : bytesToHex(value),
    };
  });
}

/**
 * Strictly parse and verify a canonical QMR encoding against an expected hash.
 * Rejects wrong version, unknown/out-of-order field ids, wrong fixed lengths,
 * trailing bytes, and wrong domain tag.
 */
function verifyQMRHex(encodedHex, expectedHashHex, options = {}) {
  const domain = options.domain || 'QMR2';
  const expectedVersion = options.versionByte ?? 2;
  let bytes;
  try {
    bytes = hexToBytes(encodedHex);
  } catch (err) {
    return { valid: false, reason: err.message, computedHash: null, fields: null };
  }
  const parsed = {};
  let off = 0;
  let prevId = -1;
  while (off < bytes.length) {
    if (off + 3 > bytes.length) {
      return { valid: false, reason: 'truncated TLV header', computedHash: null, fields: null };
    }
    const id = bytes[off];
    const len = (bytes[off + 1] << 8) | bytes[off + 2];
    off += 3;
    if (off + len > bytes.length) {
      return { valid: false, reason: 'truncated TLV value', computedHash: null, fields: null };
    }
    const def = QMR_FIELDS.find(d => d.id === id);
    if (!def) {
      return { valid: false, reason: `unknown field id 0x${id.toString(16).padStart(2, '0')} (fail closed)`, computedHash: null, fields: null };
    }
    if (id <= prevId) {
      return { valid: false, reason: 'fields out of canonical order or duplicated', computedHash: null, fields: null };
    }
    if (def.size !== null && len !== def.size) {
      return { valid: false, reason: `field ${def.name}: expected ${def.size} bytes, got ${len}`, computedHash: null, fields: null };
    }
    const raw = bytes.slice(off, off + len);
    off += len;
    prevId = id;
    if (def.type === 'hash32') parsed[def.name] = bytesToHex(raw);
    else if (def.type === 'ascii') parsed[def.name] = String.fromCharCode(...raw);
    else if (def.type === 'u8') parsed[def.name] = raw[0];
    else if (def.type === 'u16') parsed[def.name] = (raw[0] << 8) | raw[1];
    else if (def.type === 'u32') parsed[def.name] = ((raw[0] << 24) | (raw[1] << 16) | (raw[2] << 8) | raw[3]) >>> 0;
  }
  if (QMR_FIELDS.some(d => !(d.name in parsed))) {
    return { valid: false, reason: 'missing required QMR field', computedHash: null, fields: null };
  }
  if (parsed.version !== 2 || expectedVersion !== 2) {
    return { valid: false, reason: `unsupported QMR version ${parsed.version} (must be 2)`, computedHash: null, fields: parsed };
  }
  const tag = utf8Bytes(domain);
  const preimage = new Uint8Array(tag.length + bytes.length);
  preimage.set(tag, 0);
  preimage.set(bytes, tag.length);
  const computedHash = bytesToHex(sha256Bytes(preimage));
  const valid = computedHash === String(expectedHashHex).toLowerCase();
  return {
    valid,
    reason: valid ? 'canonical v2 receipt verified' : 'QMRHash mismatch (domain, byte order, or field tampering)',
    computedHash,
    fields: parsed,
  };
}

// ---------------------------------------------------------------------------
// MSE-1 predicate (specification/mse-1.md; semantics of prototype/qmigrate/mse.py)
// ---------------------------------------------------------------------------

const POLICY_CLASSICAL = 'CLASSICAL_ONLY';
const POLICY_HYBRID = 'HYBRID_AND';
const POLICY_PQ = 'PQ_ONLY';

const ALLOWED_ALGORITHMS = Object.freeze({
  'SLH-DSA-128s': { min_version: 1, stateful: false, family: 'hash' },
  'SLH-DSA-128f': { min_version: 1, stateful: false, family: 'hash' },
  'ML-DSA-65': { min_version: 1, stateful: false, family: 'lattice' },
  'SHRINCS': { min_version: 1, stateful: true, family: 'hash' },
  'SHRIMPS': { min_version: 1, stateful: true, family: 'hash' },
});

const ALLOWED_TRANSITIONS = Object.freeze({
  [POLICY_CLASSICAL]: [POLICY_CLASSICAL, POLICY_HYBRID, POLICY_PQ],
  [POLICY_HYBRID]: [POLICY_HYBRID],
  [POLICY_PQ]: [POLICY_PQ],
});

const FORBIDDEN_EVIDENCE_KEYS = Object.freeze([
  'seed', 'mnemonic', 'private_key', 'privkey', 'xpriv',
  'seed_phrase', 'entropy', 'backup_phrase', 'master_key',
]);

const CHECK_ORDER = Object.freeze([
  'ownership', 'binding', 'policy_monotonicity', 'hybrid_completeness',
  'pq_algorithm', 'stateful_signer', 'replay_context', 'amounts', 'no_secret_leakage',
]);

/**
 * Evaluate the MSE-1 predicate over negative.json's mse_cases[].input schema.
 * Fail-closed; returns { passed, error_codes, checks, errors } with errors in
 * exact check order 1..9. Chain-binding mismatch short-circuits like
 * MSEValidator.evaluate_on_chain().
 */
function evaluateMSE(input) {
  const errors = [];
  const checks = {};

  function fail(check, code, detail) {
    checks[check] = false;
    errors.push({ code, check, detail });
  }

  // Chain binding (on-chain evaluation; rejects cross-network replay).
  if (input.genesis_hash !== input.audited_genesis_hash) {
    checks.chain_binding = false;
    errors.push({
      code: 'MSE-ERR-RPL-03',
      check: 'chain_binding',
      detail: 'genesis hash mismatch (cross-network replay)',
    });
    return { passed: false, error_codes: ['MSE-ERR-RPL-03'], checks, errors };
  }

  const srcPolicy = input.source_policy;
  const dstPolicy = input.destination_policy;

  // 1. Ownership authorization (consumes Bitcoin's spend verdict).
  const ownership = Boolean(input.classical_valid);
  checks.ownership = ownership;
  if (!ownership) {
    fail('ownership', 'MSE-ERR-OWN-01', 'no valid authorisation for the source UTXO');
  }

  // 2. Destination binding: signed destination == owner-confirmed destination.
  const binding = Boolean(input.signed_destination_matches);
  checks.binding = binding;
  if (!binding) {
    fail('binding', 'MSE-ERR-BIND-01',
      'signed destination differs from intended destination (destination substitution)');
  }

  // 3. Policy monotonicity / explicit policy change.
  const monoOk = (ALLOWED_TRANSITIONS[srcPolicy] || []).includes(dstPolicy);
  const explicitCase = srcPolicy === POLICY_HYBRID && dstPolicy === POLICY_PQ;
  const explicitOk = Boolean(input.explicit_policy_change
    && String(input.policy_change_threat_model || '').trim());
  checks.explicit_policy_change = explicitCase ? explicitOk : true;
  checks.policy_monotonicity = monoOk || (explicitCase && explicitOk);
  if (explicitCase && !explicitOk) {
    fail('policy_monotonicity', 'MSE-ERR-POL-03',
      'HYBRID_AND -> PQ_ONLY is an explicit policy change, not a monotonic transition: '
      + 'requires explicit owner action and a stated threat model');
  } else if (!monoOk && !explicitCase) {
    fail('policy_monotonicity', 'MSE-ERR-POL-01',
      `forbidden downgrade ${srcPolicy} -> ${dstPolicy}`);
  }

  // 4. Hybrid policy completeness.
  let hybridOk = true;
  if (dstPolicy === POLICY_HYBRID) {
    hybridOk = Boolean(input.classical_valid && input.pq_valid);
  } else if (dstPolicy === POLICY_PQ) {
    hybridOk = Boolean(input.pq_valid || input.classical_valid);
    // A supplied signed destination must itself carry PQ authorization.
    if (!input.pq_valid && input.signed_destination_matches === false) hybridOk = false;
  }
  checks.hybrid_completeness = hybridOk;
  if (!hybridOk) {
    fail('hybrid_completeness', 'MSE-ERR-POL-02',
      'HYBRID_AND requires both classical and PQ authorisation');
  }

  // 5. PQ algorithm registry (fail closed).
  const algo = ALLOWED_ALGORITHMS[input.algo_id];
  let pqOk = true;
  if (dstPolicy !== POLICY_CLASSICAL) {
    if (!algo) {
      pqOk = false;
      fail('pq_algorithm', 'MSE-ERR-ALG-01',
        `algorithm ${JSON.stringify(input.algo_id)} not in registry (fail closed)`);
    } else if (input.algo_version < algo.min_version) {
      pqOk = false;
      fail('pq_algorithm', 'MSE-ERR-ALG-02',
        `algorithm version ${input.algo_version} below minimum ${algo.min_version}`);
    }
  }
  checks.pq_algorithm = pqOk;

  // 6. Stateful-signer interlock.
  let statefulOk = true;
  if (algo && algo.stateful && input.stateful_signer) {
    const st = input.stateful_signer;
    if (st.counter <= st.last_seen_counter) {
      statefulOk = false;
      fail('stateful_signer', 'MSE-ERR-STF-01', 'signer counter rollback / reuse detected');
    } else if (st.counter >= st.budget) {
      statefulOk = false;
      fail('stateful_signer', 'MSE-ERR-STF-02', 'signing budget exhausted');
    } else if (st.device_restored && st.path === 'compact') {
      statefulOk = false;
      fail('stateful_signer', 'MSE-ERR-STF-03',
        'restored device must use the stateless fallback path, never the compact stateful path');
    } else if (st.path === 'compact' && !st.reserved_before_release) {
      statefulOk = false;
      fail('stateful_signer', 'MSE-ERR-STF-04',
        'counter must be durably reserved BEFORE signature release; if durability across '
        + 'power loss is uncertain, use the stateless fallback path');
    } else if (st.path === 'compact' && st.sibling_restored) {
      statefulOk = false;
      fail('stateful_signer', 'MSE-ERR-STF-05',
        'a sibling device restored/cloned from the same backup may reuse signer state; '
        + 'compact path unsafe without proof of uniqueness - use the stateless fallback path');
    }
  }
  checks.stateful_signer = statefulOk;

  // 7. Replay / context: single-use intent, unexpired.
  let replayOk = true;
  if (input.intent_replayed) {
    replayOk = false;
    fail('replay_context', 'MSE-ERR-RPL-01', 'intent ID already consumed (replay)');
  } else if (input.current_height > input.expires_at_height) {
    replayOk = false;
    fail('replay_context', 'MSE-ERR-RPL-02', 'intent expired');
  }
  checks.replay_context = replayOk;

  // 8. Amounts: 0 < amount(U_d) + fee <= amount(U_s).
  const amountsOk = 0 < input.destination_amount_sats
    && input.destination_amount_sats + input.fee_sats <= input.source_amount_sats;
  checks.amounts = amountsOk;
  if (!amountsOk) {
    fail('amounts', 'MSE-ERR-AMT-01',
      'destination amount + fee exceeds source amount (or non-positive)');
  }

  // 9. No secret leakage into evidence/receipt material.
  const forbidden = new Set(FORBIDDEN_EVIDENCE_KEYS);
  const leakOk = !(input.forbidden_evidence_keys || []).some(k => forbidden.has(k));
  checks.no_secret_leakage = leakOk;
  if (!leakOk) {
    fail('no_secret_leakage', 'MSE-ERR-LEAK-01',
      'evidence contains a forbidden secret-bearing field');
  }

  return {
    passed: errors.length === 0,
    error_codes: errors.map(e => e.code),
    checks,
    errors,
  };
}

// ---------------------------------------------------------------------------
// Lifecycle state machine (specification/state-machine.md)
// ---------------------------------------------------------------------------

const STATES = Object.freeze([
  'DISCOVERED', 'PREPARED', 'AUTHORIZED', 'BROADCAST', 'CONFIRMED',
  'VERIFIED', 'RECONCILED', 'REJECTED', 'UNKNOWN', 'CONFLICTED',
]);

const TRANSITIONS = Object.freeze({
  DISCOVERED: { prepare: 'PREPARED', invalid_signature: 'REJECTED' },
  PREPARED: { authorize_ok: 'AUTHORIZED', invalid_signature: 'REJECTED' },
  AUTHORIZED: { broadcast: 'BROADCAST', invalid_signature: 'REJECTED', unconfirmed_timeout: 'UNKNOWN' },
  BROADCAST: { confirmed: 'CONFIRMED', competing_spend: 'CONFLICTED', unconfirmed_timeout: 'UNKNOWN' },
  CONFIRMED: {
    verify_ok: 'VERIFIED', competing_spend: 'CONFLICTED',
    verify_failed_unknown: 'UNKNOWN', reorg_orphaned: 'UNKNOWN',
    reorg_competing_confirmed: 'CONFLICTED', reorg_replaced_with_tx: 'UNKNOWN',
  },
  VERIFIED: {
    reconcile_ok: 'RECONCILED', reconcile_mismatch: 'UNKNOWN',
    reorg_orphaned: 'UNKNOWN', reorg_competing_confirmed: 'CONFLICTED',
    reorg_replaced_with_tx: 'UNKNOWN',
  },
  UNKNOWN: { confirmed: 'CONFIRMED', still_unknown: 'UNKNOWN', competing_spend: 'CONFLICTED' },
  // RECONCILED is NOT terminal: a reorg withdraws completion.
  RECONCILED: {
    reorg_orphaned: 'UNKNOWN', reorg_competing_confirmed: 'CONFLICTED',
    reorg_replaced_with_tx: 'UNKNOWN',
  },
  REJECTED: {},
  CONFLICTED: {},
});

function can(state, event) {
  return Object.prototype.hasOwnProperty.call(TRANSITIONS[state] || {}, event);
}

/** Fire one lifecycle event; throws on an undefined (illegal) transition. */
function fire(state, event) {
  const next = (TRANSITIONS[state] || {})[event];
  if (next === undefined) {
    throw new Error(`illegal transition ${state} --${event}--> (undefined)`);
  }
  return next;
}

/** Run an event sequence; never throws, returning history + illegal diagnostic. */
function runEvents(events, start = 'DISCOVERED') {
  let state = start;
  const history = [state];
  for (const event of events) {
    try {
      state = fire(state, event);
    } catch (err) {
      return { state, history, illegal: true, error: err.message, failedEvent: event };
    }
    history.push(`${event} -> ${state}`);
  }
  return { state, history, illegal: false, error: null, failedEvent: null };
}

globalThis.QMigrate = {
  // Explicit re-export list is mirrored verbatim in qmigrate-classic.js
  // (see README.md / test_demo.mjs sync check) for file:// fallback support.
  sha256Bytes, sha256Hex, bytesToHex, hexToBytes, reverseHex,
  QMR_FIELDS, qmrTLVBytes, canonicalEncodeQMR, qmrHash, qmrFieldRows, verifyQMRHex,
  POLICY_CLASSICAL, POLICY_HYBRID, POLICY_PQ, ALLOWED_ALGORITHMS,
  ALLOWED_TRANSITIONS, FORBIDDEN_EVIDENCE_KEYS, CHECK_ORDER, evaluateMSE,
  STATES, TRANSITIONS, can, fire, runEvents,
};
