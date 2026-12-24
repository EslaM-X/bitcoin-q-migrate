/**
 * Offline conformance test for docs/demo/qmigrate.js.
 * Run: node test_demo.mjs
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  sha256Hex, reverseHex, canonicalEncodeQMR, qmrHash, qmrFieldRows, verifyQMRHex,
  evaluateMSE, TRANSITIONS, fire, runEvents, STATES, CHECK_ORDER,
} from './qmigrate.js';

const vectors = JSON.parse(readFileSync(new URL('../../test-vectors/vectors.json', import.meta.url), 'utf8'));
const negative = JSON.parse(readFileSync(new URL('../../test-vectors/negative.json', import.meta.url), 'utf8'));
const v = vectors.valid_migration;
const PUBLISHED_HASH = 'e343a1e45daf9f59cb3fa2734cc66538f0cc7282219ddf9a1d2c54acc9e7ec70';

let passed = 0;
function check(label, fn) {
  fn();
  passed++;
  console.log(`  ✓ ${label}`);
}

console.log('Q-Migrate offline demo conformance suite');
console.log('─'.repeat(60));

console.log('\n[1] SHA-256 (FIPS 180-4, pure JS)');
check('sha256Hex("abc") = ba7816bf…', () => {
  assert.equal(sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});
check('sha256Hex("") = e3b0c442…', () => {
  assert.equal(sha256Hex(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
});
check('sha256Hex(long multi-block input)', () => {
  const msg = 'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq';
  assert.equal(sha256Hex(msg), '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
});

console.log('\n[2] Published vector / QMR v2 canonical encoding');
const fields = {
  version: v.qmr_version,
  genesis_hash: v.genesis_hash,
  source_txid: v.source_txid,
  source_vout: v.source_vout,
  destination_commitment: v.destination_commitment,
  policy_id: v.policy,
  algo_id: v.algo_id,
  algo_version: v.algo_version,
  txid: v.txid,
  block_height: v.block_height,
  confirm_block_hash: v.confirming_block_hash,
};
check('canonical encode hex equals vector', () => {
  assert.equal(canonicalEncodeQMR(fields), v.qmr_canonical_encode_hex);
});
check('published QMRHash equals e343a1e45daf9f59cb3fa2734cc66538f0cc7282219ddf9a1d2c54acc9e7ec70', () => {
  assert.equal(qmrHash(fields), PUBLISHED_HASH);
  assert.equal(qmrHash(fields), v.qmr_hash_hex);
});
check('qmrFieldRows covers 0x01..0x0B in order', () => {
  const rows = qmrFieldRows(fields);
  assert.equal(rows.length, 11);
  assert.deepEqual(rows.map(r => r.id), ['0x01', '0x02', '0x03', '0x04', '0x05', '0x06',
    '0x07', '0x08', '0x09', '0x0A', '0x0B']);
});
check('reverseHex(genesis) == genesis_hash_rpc_display', () => {
  assert.equal(reverseHex(v.genesis_hash), v.genesis_hash_rpc_display);
  assert.equal(reverseHex(v.genesis_hash_rpc_display), v.genesis_hash);
});
check('using RPC display order in 0x02/0x0B changes the QMRHash', () => {
  const displayFields = {
    ...fields,
    genesis_hash: reverseHex(fields.genesis_hash),
    confirm_block_hash: reverseHex(fields.confirm_block_hash),
  };
  assert.notEqual(qmrHash(displayFields), PUBLISHED_HASH);
});

console.log('\n[3] QMR negative conformance cases (negative.json: qmr_cases)');
for (const c of negative.qmr_cases) {
  check(`${c.id}`, () => {
    const res = verifyQMRHex(c.canonical_encode_hex, c.expected_hash_hex, {
      versionByte: c.version_byte,
      domain: c.domain || 'QMR2',
    });
    assert.equal(res.valid, c.expect_verify, res.reason);
  });
}

console.log('\n[4] MSE-1 predicate cases (negative.json: mse_cases)');
for (const c of negative.mse_cases) {
  check(`${c.id} → ${c.expected.error_codes.join(',') || 'PASS'}`, () => {
    const res = evaluateMSE(c.input);
    assert.equal(res.passed, c.expected.passed, `${c.id}: passed`);
    assert.deepEqual(res.error_codes, c.expected.error_codes, `${c.id}: error_codes`);
    assert.deepEqual(res.checks, c.expected.checks, `${c.id}: checks`);
  });
}
check('named error codes are emitted in check order 1..9', () => {
  const input = negative.mse_cases[0].input;
  const res = evaluateMSE({
    ...input,
    classical_valid: false,
    signed_destination_matches: false,
    destination_amount_sats: 100000,
    forbidden_evidence_keys: ['seed'],
  });
  assert.deepEqual(res.error_codes, [
    'MSE-ERR-OWN-01', 'MSE-ERR-BIND-01', 'MSE-ERR-AMT-01', 'MSE-ERR-LEAK-01',
  ]);
});

console.log('\n[5] Lifecycle state machine (negative.json: lifecycle_cases)');
check('all 10 states present in TRANSITIONS', () => {
  assert.deepEqual(Object.keys(TRANSITIONS).sort(), [...STATES].sort());
});
for (const c of negative.lifecycle_cases) {
  check(`${c.id} → ${c.expected_state || 'ILLEGAL'}`, () => {
    const res = runEvents(c.events);
    if (c.expected_illegal) {
      assert.equal(res.illegal, true);
      assert.match(res.error, /^illegal transition /);
    } else {
      assert.equal(res.illegal, false, res.error);
      assert.equal(res.state, c.expected_state);
      assert.equal(res.state === 'RECONCILED', c.expect_reconciled);
      assert.deepEqual(res.history, c.final_history);
    }
  });
}
check('fire() rejects illegal BROADCAST --verify_ok-->', () => {
  assert.throws(() => fire('BROADCAST', 'verify_ok'), /illegal transition BROADCAST --verify_ok-->/);
});
check('RECONCILED exits via reorg and is reachable again', () => {
  const res = runEvents(['prepare', 'authorize_ok', 'broadcast', 'confirmed', 'verify_ok',
    'reconcile_ok', 'reorg_orphaned', 'confirmed', 'verify_ok', 'reconcile_ok']);
  assert.equal(res.illegal, false);
  assert.equal(res.state, 'RECONCILED');
});
check('CHECK_ORDER has all 9 MSE-1 checks', () => {
  assert.equal(CHECK_ORDER.length, 9);
});

console.log('\n[6] Classic fallback sync (file:// double-click support)');
check('qmigrate-classic.js matches qmigrate.js with export block replaced', () => {
  const src = readFileSync(new URL('./qmigrate.js', import.meta.url), 'utf8');
  const classic = readFileSync(new URL('./qmigrate-classic.js', import.meta.url), 'utf8');
  const marker = '\nexport {\n';
  const idx = src.lastIndexOf(marker);
  assert.ok(idx > 0);
  assert.equal(classic, src.slice(0, idx) + '\nglobalThis.QMigrate = {\n' + src.slice(idx + marker.length));
});

console.log('\n' + '─'.repeat(60));
console.log(`PASS: ${passed} assertions, 0 failures`);
