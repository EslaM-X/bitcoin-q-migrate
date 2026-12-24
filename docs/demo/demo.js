/**
 * Q-Migrate / MSE-1 — offline interactive demo controller.
 *
 * Inputs mirror test-vectors/vectors.json and test-vectors/negative.json.
 * Every hash, TLV byte, MSE-1 verdict, error code and lifecycle state is
 * computed live by qmigrate.js — no precomputed pass/fail strings.
 */
(function () {
  'use strict';

  // -------------------------------------------------------------------------
  // Published vector inputs (verbatim from test-vectors/vectors.json)
  // -------------------------------------------------------------------------
  const VECTOR = {
    qmr_version: 2,
    genesis_hash: '6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000',
    genesis_hash_rpc_display: '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f',
    source_txid: '5a2aa70a66073cb3e21e8ed0e965fd547dfea1bf568617ccd83bf55e7561afa4',
    source_vout: 2,
    destination_commitment: 'ceb5f103459733492422415f17c8bf03e3aac8bb517b226c796b92ddd0a30294',
    policy: 'PQ_ONLY',
    algo_id: 'SLH-DSA-128s',
    algo_version: 1,
    txid: 'd5db7da175c94cc707ff01d04bc0b1905d34b02852166cfa8e53513a632dda37',
    block_height: 900001,
    confirming_block_hash: '361fba56e6866679c86939901ab205925a2fee5a4e3a3ea84024060d15e0cec9',
    source_amount_sats: 100000,
    destination_amount_sats: 99000,
    fee_sats: 1000,
    qmr_canonical_encode_hex: '010001020200206fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d61900000000000300205a2aa70a66073cb3e21e8ed0e965fd547dfea1bf568617ccd83bf55e7561afa404000400000002050020ceb5f103459733492422415f17c8bf03e3aac8bb517b226c796b92ddd0a3029406000750515f4f4e4c5907000c534c482d4453412d313238730800020001090020d5db7da175c94cc707ff01d04bc0b1905d34b02852166cfa8e53513a632dda370a0004000dbba10b0020361fba56e6866679c86939901ab205925a2fee5a4e3a3ea84024060d15e0cec9',
    qmr_hash_hex: 'e343a1e45daf9f59cb3fa2734cc66538f0cc7282219ddf9a1d2c54acc9e7ec70',
  };

  // Baseline MSE-1 predicate inputs (common fields from negative.json mse_cases[])
  const BASE_MSE = {
    source_policy: 'CLASSICAL_ONLY',
    source_amount_sats: VECTOR.source_amount_sats,
    destination_policy: VECTOR.policy,
    destination_amount_sats: VECTOR.destination_amount_sats,
    fee_sats: VECTOR.fee_sats,
    algo_id: VECTOR.algo_id,
    algo_version: VECTOR.algo_version,
    classical_valid: true,
    pq_valid: true,
    signed_destination_matches: true,
    explicit_policy_change: false,
    policy_change_threat_model: '',
    intent_id: '49ca5413f88fda469c466ebe4f5715578b94530b9e651f5714d0d83e8e07f41a',
    intent_replayed: false,
    current_height: 900000,
    expires_at_height: 900100,
    genesis_hash: VECTOR.genesis_hash,
    audited_genesis_hash: VECTOR.genesis_hash,
    forbidden_evidence_keys: [],
    stateful_signer: null,
  };

  const STATEFUL_BASE = {
    budget: 4294967296,
    counter: 6,
    device_restored: false,
    last_seen_counter: 5,
    path: 'compact',
    reserved_before_release: true,
    sibling_restored: false,
  };

  const HAPPY_PATH = ['prepare', 'authorize_ok', 'broadcast', 'confirmed', 'verify_ok', 'reconcile_ok'];
  const REORG_PATH = [...HAPPY_PATH, 'reorg_orphaned', 'confirmed', 'verify_ok', 'reconcile_ok'];
  const COMPETING_PATH = [...HAPPY_PATH, 'reorg_competing_confirmed'];
  const ILLEGAL_PATH = ['prepare', 'authorize_ok', 'broadcast', 'verify_ok'];

  // Scenario definitions carry ONLY inputs and events — never expected verdicts.
  const SCENARIOS = [
    {
      id: 'published', group: 'vector',
      title: 'Published vector', sub: 'Internal byte order · canonical v2 TLV',
      detail: 'Constructs all 11 QMR v2 fields from test-vectors/vectors.json in internal byte order, '
        + 'encodes canonical TLV (u16be length), and computes QMRHash = SHA256("QMR2" ‖ CanonicalEncode(E)) '
        + 'with pure-JS FIPS 180-4 SHA-256. Use the byte-order toggle to see why RPC display hex must be reversed.',
      mse: {}, events: HAPPY_PATH,
    },
    {
      id: 'bind', group: 'mse',
      title: 'Destination substitution', sub: 'Signed output ≠ owner-confirmed output',
      detail: 'The signed destination commitment differs from the destination the owner confirmed. '
        + 'MSE-1 check 2 compares the two commitments and returns a named binding error before broadcast.',
      mse: { signed_destination_matches: false }, events: HAPPY_PATH,
    },
    {
      id: 'pol01', group: 'mse',
      title: 'PQ → classical downgrade', sub: 'PQ_ONLY → CLASSICAL_ONLY',
      detail: 'A silent downgrade from post-quantum-only authorization back to classical-only. '
        + 'The monotonicity lattice forbids this transition regardless of signature validity.',
      mse: { source_policy: 'PQ_ONLY', destination_policy: 'CLASSICAL_ONLY', pq_valid: false },
      events: HAPPY_PATH,
    },
    {
      id: 'pol03-silent', group: 'mse',
      title: 'HYBRID_AND → PQ_ONLY (silent)', sub: 'No explicit owner action',
      detail: 'HYBRID_AND → PQ_ONLY is NOT a monotonic transition: if the PQ scheme fails while the '
        + 'classical key still holds, dropping the classical co-requirement loses defence-in-depth. '
        + 'Without an explicit owner action plus stated threat model, MSE-1 check 3 rejects it.',
      mse: { source_policy: 'HYBRID_AND' }, events: HAPPY_PATH,
    },
    {
      id: 'pol03-explicit', group: 'mse',
      title: 'HYBRID_AND → PQ_ONLY (explicit)', sub: 'Owner action + stated threat model',
      detail: 'Same policy transition, now with explicit_policy_change = true and a stated threat model. '
        + 'MSE-1 permits it as a deliberate policy change — computed live, not a hardcoded pass.',
      mse: {
        source_policy: 'HYBRID_AND',
        explicit_policy_change: true,
        policy_change_threat_model: 'Owner retires classical co-signature after review of PQ scheme failure modes',
      },
      events: HAPPY_PATH,
    },
    {
      id: 'stf-safe', group: 'stateful',
      title: 'Power loss after reservation', sub: 'SHRINCS compact · durable reservation',
      detail: 'Counter 6 was durably reserved before signature release (last_seen_counter = 5, budget = 2³²). '
        + 'A power loss between reservation and release merely burns a counter value — safe.',
      mse: { algo_id: 'SHRINCS', stateful_signer: { ...STATEFUL_BASE } }, events: HAPPY_PATH,
    },
    {
      id: 'stf04', group: 'stateful',
      title: 'Release without reservation', sub: 'SHRINCS compact · reserved_before_release = false',
      detail: 'The signature was released without durably reserving the counter first. '
        + 'A crash can reuse the same counter value; compact stateful signing is rejected.',
      mse: { algo_id: 'SHRINCS', stateful_signer: { ...STATEFUL_BASE, reserved_before_release: false } },
      events: HAPPY_PATH,
    },
    {
      id: 'stf05', group: 'stateful',
      title: 'Two devices from same backup', sub: 'SHRINCS compact · sibling_restored = true',
      detail: 'A sibling device restored/cloned from the same backup may exist. '
        + 'Uniqueness of signer state is unestablished, so the stateless fallback path is mandatory.',
      mse: { algo_id: 'SHRINCS', stateful_signer: { ...STATEFUL_BASE, sibling_restored: true } },
      events: HAPPY_PATH,
    },
    {
      id: 'stf01', group: 'stateful',
      title: 'Counter rollback', sub: 'SHRINCS compact · counter 3 ≤ last_seen 5',
      detail: 'A restored backup rolled the counter back below the durable high-water mark. '
        + 'Reusing a stateful-signature counter is catastrophic; MSE-1 check 6 detects it.',
      mse: { algo_id: 'SHRINCS', stateful_signer: { ...STATEFUL_BASE, counter: 3, last_seen_counter: 5 } },
      events: HAPPY_PATH,
    },
    {
      id: 'reorg-orphan', group: 'lifecycle',
      title: 'Reorg after RECONCILED', sub: 'Fresh receipt bound to block B',
      detail: 'Step through: DISCOVERED → … → RECONCILED → reorg_orphaned → UNKNOWN → confirmed → verify_ok '
        + '→ reconcile_ok. The stale receipt (0x0B = block A) is retained for audit with completion withdrawn; '
        + 're-confirmation issues a fresh receipt bound to replacement block B.',
      mse: {}, events: REORG_PATH,
    },
    {
      id: 'reorg-competing', group: 'lifecycle',
      title: 'Reorg: competing spend', sub: 'reorg_competing_confirmed → CONFLICTED',
      detail: 'After RECONCILED, a reorg confirms a competing spend of the source UTXO. '
        + 'Completion is withdrawn and the lifecycle enters the terminal CONFLICTED state; the orphaned '
        + 'receipt remains in the audit ledger.',
      mse: {}, events: COMPETING_PATH,
    },
    {
      id: 'illegal', group: 'lifecycle',
      title: 'Illegal transition', sub: 'Attempt verify_ok from BROADCAST',
      detail: 'An event sequence that skips confirmation. fire() rejects the undefined transition — '
        + 'BROADCAST ≠ CONFIRMED ≠ VERIFIED ≠ RECONCILED is a machine-checked invariant.',
      mse: {}, events: ILLEGAL_PATH,
    },
  ];

  const GROUPS = [
    { id: 'vector', title: 'Published vector & byte order', ids: ['published'] },
    { id: 'mse', title: 'MSE-1 adversarial predicate', ids: ['bind', 'pol01', 'pol03-silent', 'pol03-explicit'] },
    { id: 'stateful', title: 'Stateful-signer interlock (SHRINCS)', ids: ['stf-safe', 'stf04', 'stf05', 'stf01'] },
    { id: 'lifecycle', title: 'Reorg & lifecycle invariants', ids: ['reorg-orphan', 'reorg-competing', 'illegal'] },
  ];

  const CHECK_META = {
    ownership: ['Ownership authorization', 'MSE-ERR-OWN-01'],
    binding: ['Destination binding', 'MSE-ERR-BIND-01'],
    policy_monotonicity: ['Policy monotonicity', 'MSE-ERR-POL-01/03'],
    hybrid_completeness: ['Hybrid completeness', 'MSE-ERR-POL-02'],
    pq_algorithm: ['PQ algorithm registry', 'MSE-ERR-ALG-01/02'],
    stateful_signer: ['Stateful-signer interlock', 'MSE-ERR-STF-01..05'],
    replay_context: ['Replay / context', 'MSE-ERR-RPL-01/02'],
    amounts: ['Amounts', 'MSE-ERR-AMT-01'],
    no_secret_leakage: ['No secret leakage', 'MSE-ERR-LEAK-01'],
    chain_binding: ['Chain binding (on-chain)', 'MSE-ERR-RPL-03'],
    explicit_policy_change: ['Explicit policy change', 'MSE-ERR-POL-03'],
  };

  const GRAPH_ROWS = [
    ['DISCOVERED', 'PREPARED', 'AUTHORIZED', 'BROADCAST'],
    ['UNKNOWN', 'CONFIRMED', 'VERIFIED', 'RECONCILED'],
    ['REJECTED', 'CONFLICTED'],
  ];
  const NODE_SUB = {
    DISCOVERED: 'UTXO identified',
    PREPARED: 'dest / policy / intent',
    AUTHORIZED: 'MSE-1 fully passing',
    BROADCAST: 'tx sent, not confirmed',
    UNKNOWN: 'non-terminal, re-observe',
    CONFIRMED: 'in a block, unverified',
    VERIFIED: 'on-chain MSE + key proof',
    RECONCILED: 'not terminal (reorg)',
    REJECTED: 'terminal',
    CONFLICTED: 'terminal',
  };

  // -------------------------------------------------------------------------
  // Engine loading: ES module when available, classic fallback for file://
  // -------------------------------------------------------------------------
  async function loadEngine() {
    try {
      const mod = await import('./qmigrate.js');
      if (mod && typeof mod.qmrHash === 'function') {
        document.getElementById('engine-badge').textContent = 'engine: ES module · pure JS SHA-256';
        return mod;
      }
    } catch (_) {
      // Chromium blocks file:// ES module imports (CORS). Use classic fallback.
    }
    await new Promise((resolve, reject) => {
      const s = document.createElement('script');
      s.src = './qmigrate-classic.js';
      s.onload = resolve;
      s.onerror = () => reject(new Error('Failed to load Q-Migrate engine'));
      document.head.appendChild(s);
    });
    document.getElementById('engine-badge').textContent = 'engine: offline classic fallback · pure JS SHA-256';
    return window.QMigrate;
  }

  function esc(s) {
    return String(s).replace(/[&<>"']/g, c => (
      { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
    ));
  }

  function badge(text, kind = '') {
    return `<span class="badge ${kind}">${esc(text)}</span>`;
  }

  function vectorFields() {
    return {
      version: VECTOR.qmr_version,
      genesis_hash: VECTOR.genesis_hash,
      source_txid: VECTOR.source_txid,
      source_vout: VECTOR.source_vout,
      destination_commitment: VECTOR.destination_commitment,
      policy_id: VECTOR.policy,
      algo_id: VECTOR.algo_id,
      algo_version: VECTOR.algo_version,
      txid: VECTOR.txid,
      block_height: VECTOR.block_height,
      confirm_block_hash: VECTOR.confirming_block_hash,
    };
  }

  function applyByteOrder(fields, mode, QM) {
    if (mode !== 'display') return fields;
    return {
      ...fields,
      genesis_hash: QM.reverseHex(fields.genesis_hash),
      confirm_block_hash: QM.reverseHex(fields.confirm_block_hash),
    };
  }

  function fmtValue(v) {
    if (v === null) return 'null';
    if (typeof v === 'object') return JSON.stringify(v);
    return String(v);
  }

  // -------------------------------------------------------------------------
  // Main controller
  // -------------------------------------------------------------------------
  loadEngine().then(QM => {
    window.QMigrateDemo = QM; // inspectable from DevTools console

    const baseFields = vectorFields();
    const baseHash = QM.qmrHash(baseFields);
    const baseEncode = QM.canonicalEncodeQMR(baseFields);
    // Deterministic replacement block at the same height (internal byte order).
    const blockB = QM.sha256Hex('Q-Migrate demo: replacement confirmation block at height 900001');

    const app = {
      scenarioId: 'published',
      byteOrder: 'internal',
      step: 0,
      extraEvents: [],
    };
    const scenarioById = Object.fromEntries(SCENARIOS.map(s => [s.id, s]));

    function scenario() { return scenarioById[app.scenarioId]; }
    function mseInput() { return { ...BASE_MSE, ...scenario().mse }; }

    function fieldsWithBlock(block) {
      return { ...baseFields, confirm_block_hash: block };
    }

    function receiptState(eventsApplied) {
      const ledger = [];
      let block = baseFields.confirm_block_hash;
      let fresh = false;
      for (const ev of eventsApplied) {
        if (ev === 'reorg_orphaned' || ev === 'reorg_replaced_with_tx' || ev === 'reorg_competing_confirmed') {
          ledger.push({
            kind: 'stale', block, event: ev,
            hash: QM.qmrHash(fieldsWithBlock(block)),
            note: 'Retained for audit · completion withdrawn',
          });
          block = null;
          fresh = false;
        } else if (ev === 'confirmed' && block === null) {
          block = blockB;
          fresh = true;
        } else if ((ev === 'verify_ok' || ev === 'reconcile_ok') && fresh === true) {
          ledger.push({
            kind: 'fresh', block, event: ev,
            hash: QM.qmrHash(fieldsWithBlock(block)),
            note: 'Fresh receipt bound to replacement block B',
          });
          fresh = 'recorded';
        }
      }
      return {
        ledger,
        activeFields: block === null ? null : fieldsWithBlock(block),
        activeBlock: block,
        isFresh: ledger.some(e => e.kind === 'fresh'),
      };
    }

    // ---- scenario buttons --------------------------------------------------
    function renderScenarios() {
      const groupsHtml = GROUPS.map(g => `
        <div class="group">
          <div class="group-title">${esc(g.title)}</div>
          <div class="scenario-buttons">
            ${g.ids.map(id => {
              const s = scenarioById[id];
              return `<button type="button" class="scenario-btn${id === app.scenarioId ? ' active' : ''}" data-scenario="${esc(id)}">
                <strong>${esc(s.title)}</strong><small>${esc(s.sub)}</small></button>`;
            }).join('')}
          </div>
        </div>`).join('');
      document.getElementById('scenario-groups').innerHTML = `<div class="groups">${groupsHtml}</div>`;
      document.querySelectorAll('[data-scenario]').forEach(btn => {
        btn.addEventListener('click', () => selectScenario(btn.dataset.scenario));
      });
    }

    function selectScenario(id) {
      app.scenarioId = id;
      app.byteOrder = 'internal';
      app.step = scenarioById[id].events.length;
      app.extraEvents = [];
      render();
    }

    // ---- scenario brief ----------------------------------------------------
    function renderBrief() {
      const s = scenario();
      document.getElementById('scenario-brief').innerHTML = `
        <h2>${esc(s.title)}</h2><p>${esc(s.detail)}</p>`;
    }

    // ---- MSE-1 panel -------------------------------------------------------
    function renderMSE() {
      const input = mseInput();
      const res = QM.evaluateMSE(input);

      const verdictEl = document.getElementById('mse-verdict');
      verdictEl.className = 'verdict ' + (res.passed ? 'big-pass' : 'big-fail');
      verdictEl.innerHTML = res.passed
        ? `${badge('PASSED', 'pass')} <span class="verdict-title">MSE-1 envelope satisfied</span>
           <span class="muted">0 named error codes · ${Object.keys(res.checks).length} checks evaluated</span>`
        : `${badge('REJECTED', 'fail')} <span class="verdict-title">MSE-1 predicate failed</span>
           <span class="muted">${res.error_codes.length} named error code${res.error_codes.length > 1 ? 's' : ''}</span>`;

      const errorsEl = document.getElementById('mse-errors');
      errorsEl.innerHTML = res.errors.map(e => `
        <div class="error-item">
          <div class="err-top">${badge(e.code, 'err')}${badge('check ' + e.check, 'blue')}</div>
          <div class="err-detail">${esc(e.detail)}</div>
        </div>`).join('');

      const order = [...QM.CHECK_ORDER.filter(k => k in res.checks)];
      if ('chain_binding' in res.checks) order.push('chain_binding');
      const errorsByCheck = {};
      for (const e of res.errors) (errorsByCheck[e.check] ||= []).push(e.code);

      document.getElementById('mse-checks').innerHTML = order.map((key, idx) => {
        const ok = res.checks[key];
        const [name, codeHint] = CHECK_META[key] || [key, ''];
        const codes = (errorsByCheck[key] || []).map(c => badge(c, 'err')).join('');
        let sub = codeHint;
        if (key === 'policy_monotonicity' && 'explicit_policy_change' in res.checks) {
          sub += ` · explicit_policy_change = ${res.checks.explicit_policy_change}`;
        }
        return `<div class="check ${ok ? 'pass' : 'fail'}">
          <div class="check-idx">${key === 'chain_binding' ? 'ctx' : String(idx + 1).padStart(2, '0')}</div>
          <div class="check-body">
            <div class="check-name">${esc(name)}<span class="status">${ok ? 'PASS' : 'FAIL'}</span></div>
            <div class="check-sub">${esc(sub)}</div>
            ${codes ? `<div class="check-codes">${codes}</div>` : ''}
          </div>
        </div>`;
      }).join('');

      const keys = new Set([...Object.keys(BASE_MSE), ...Object.keys(input)]);
      const diffs = [...keys].filter(k => fmtValue(BASE_MSE[k]) !== fmtValue(input[k]));
      document.getElementById('mse-diff').innerHTML = diffs.length
        ? diffs.map(k => `<div class="diff-row">
            <span class="diff-key">${esc(k)}</span>
            <span class="diff-old">${esc(fmtValue(BASE_MSE[k]))}</span>
            <span class="muted">→</span>
            <span class="diff-new">${esc(fmtValue(input[k]))}</span></div>`).join('')
        : '<div class="muted">No input delta — identical to the published vector baseline. '
          + 'The MSE-1 checks above and receipt on the right are both computed live.</div>';
      return res;
    }

    // ---- QMR panel ---------------------------------------------------------
    function renderQMR(receipt) {
      const displayFields = applyByteOrder(
        receipt.activeFields || baseFields,
        app.byteOrder,
        QM,
      );
      const currentEncode = QM.canonicalEncodeQMR(displayFields);
      const currentHash = QM.qmrHash(displayFields);
      const verification = QM.verifyQMRHex(currentEncode, VECTOR.qmr_hash_hex, { versionByte: displayFields.version });

      document.querySelectorAll('#order-toggle button').forEach(b => {
        b.classList.toggle('active', b.dataset.order === app.byteOrder);
      });

      const ruleEl = document.getElementById('order-rule');
      if (app.byteOrder === 'internal') {
        ruleEl.innerHTML = `Internal order (header serialization): <code>0x02</code> genesis = <code>${esc(displayFields.genesis_hash)}</code>,
          <code>0x0B</code> confirming block = <code>${esc(displayFields.confirm_block_hash)}</code>.<br>
          Live check: <code>reverseHex("${esc(VECTOR.genesis_hash_rpc_display)}")</code> =
          <code>${esc(QM.reverseHex(VECTOR.genesis_hash_rpc_display))}</code>
          ${QM.reverseHex(VECTOR.genesis_hash_rpc_display) === baseFields.genesis_hash ? '(equals 0x02 ✓)' : '(mismatch)'}`;
      } else {
        ruleEl.innerHTML = `RPC display hex used <em>without</em> byte-wise reversal — violates <code>qmr-format.md</code>.
          Correct reversal: <code>reverseHex(0x02)</code> = <code>${esc(QM.reverseHex(baseFields.genesis_hash))}</code>,
          <code>reverseHex(0x0B)</code> = <code>${esc(QM.reverseHex(baseFields.confirm_block_hash))}</code>.
          Encoding display order changes the QMRHash.`;
      }

      document.getElementById('qmr-hash-box').innerHTML = `
        <div class="hash-row"><span class="hash-label">Live QMRHash (${esc(app.byteOrder)} byte order${receipt.isFresh ? ' · fresh receipt' : ''})</span>
          ${badge(currentHash === VECTOR.qmr_hash_hex ? 'matches published vector' : 'differs from published vector',
            currentHash === VECTOR.qmr_hash_hex ? 'ok' : 'err')}</div>
        <div class="hash-value accent">${esc(currentHash)}</div>
        <div class="hash-label" style="margin-top:10px">Published vector QMRHash (test-vectors/vectors.json)</div>
        <div class="hash-value muted">${esc(VECTOR.qmr_hash_hex)}</div>`;

      const compare = [];
      compare.push(`<div class="compare-line">${badge('live QMRHash', 'blue')}
        <span>${esc(currentHash)}</span>
        ${badge(currentHash === VECTOR.qmr_hash_hex ? 'MATCH' : 'MISMATCH', currentHash === VECTOR.qmr_hash_hex ? 'ok' : 'err')}
        <span class="muted">vs. published hash</span></div>`);
      compare.push(`<div class="compare-line">${badge('live canonical TLV', 'blue')}
        <span class="muted">${currentEncode.length / 2} bytes · ${currentEncode === VECTOR.qmr_canonical_encode_hex ? 'equals' : 'differs from'} published TLV encoding</span>
        ${badge(currentEncode === VECTOR.qmr_canonical_encode_hex ? 'MATCH' : 'MISMATCH',
          currentEncode === VECTOR.qmr_canonical_encode_hex ? 'ok' : 'err')}</div>`);
      compare.push(`<div class="compare-line">${badge('strict verifyQMRHex', 'blue')}
        <span>${esc(verification.reason)}</span>
        ${badge(verification.valid ? 'VALID' : 'REJECTED', verification.valid ? 'ok' : 'err')}</div>`);
      if (currentHash !== baseHash) {
        compare.push(`<div class="compare-line">${badge('before → after', 'orange')}
          <span class="mono muted">${esc(baseHash)}</span><span class="muted">→</span>
          <span class="mono">${esc(currentHash)}</span>
          ${badge('QMRHash CHANGED', 'orange')}</div>`);
      } else {
        compare.push(`<div class="compare-line">${badge('before → after', 'orange')}
          <span class="muted">QMRHash unchanged — this scenario modifies the MSE-1 predicate or lifecycle, not the canonical receipt bytes.</span></div>`);
      }
      document.getElementById('qmr-compare').innerHTML = compare.join('');

      const flagged = new Set();
      if (app.byteOrder === 'display') flagged.add('0x02').add('0x0B');
      if (app.byteOrder === 'internal' && receipt.activeBlock && receipt.activeBlock !== baseFields.confirm_block_hash) {
        flagged.add('0x0B');
      }
      const rows = QM.qmrFieldRows(displayFields);
      const hexParts = rows.map(r => {
        const chunk = `${r.id.slice(2).toLowerCase()}${r.length.toString(16).padStart(4, '0')}${r.value}`;
        return flagged.has(r.id) ? `<span class="hl">${chunk}</span>` : chunk;
      });
      const hexEl = document.getElementById('tlv-hex');
      hexEl.innerHTML = (receipt.activeFields ? '' : '<div class="badge warn" style="margin-bottom:8px">Showing STALE receipt fields — completion withdrawn</div>')
        + hexParts.join('');

      document.getElementById('tlv-body').innerHTML = rows.map(r => {
        const isHash = r.type === 'hash32';
        return `<tr class="${flagged.has(r.id) ? 'flagged' : ''}">
          <td class="id">${esc(r.id)}</td>
          <td class="name">${esc(r.name)}</td>
          <td class="len">${r.length} B</td>
          <td class="val">${esc(isHash ? r.value : r.display)}</td>
          <td class="note">${esc(r.label)}${flagged.has(r.id) ? ' · byte-order / block changed' : ''}</td>
        </tr>`;
      }).join('');
    }

    // ---- lifecycle panel ---------------------------------------------------
    function edgeLabel(from, to) {
      return Object.entries(QM.TRANSITIONS[from] || {})
        .filter(([, target]) => target === to).map(([event]) => event).join(' / ');
    }

    function renderGraph(state, history) {
      const visited = new Set(history.map(h => (h.includes(' -> ') ? h.split(' -> ')[1] : h)));
      const rowsHtml = GRAPH_ROWS.map(row => `<div class="lg-row">${row.map((st, i) => {
        const active = st === state;
        const terminalBad = active && (st === 'REJECTED' || st === 'CONFLICTED');
        const cls = ['lg-node', visited.has(st) ? 'visited' : '', active ? 'active' : '',
          terminalBad ? 'terminal-bad' : ''].filter(Boolean).join(' ');
        const label = i < row.length - 1 ? edgeLabel(st, row[i + 1]) : '';
        const arrow = label ? `<span class="lg-arrow" title="${esc(label)}">─${esc(label)}→</span>` : '';
        return `<div class="${cls}">${esc(st)}<small>${esc(NODE_SUB[st])}</small></div>${arrow}`;
      }).join('')}</div>`).join('');

      const reorgEdges = Object.entries(QM.TRANSITIONS.RECONCILED)
        .map(([ev, target]) => `<code>${esc(ev)}</code> → <code>${esc(target)}</code>`).join(' · ');
      document.getElementById('lifecycle-graph').innerHTML = rowsHtml
        + `<div class="lg-annotation">Reorg exits from RECONCILED (stale receipt retained for audit): ${reorgEdges}</div>`;
    }

    function renderLifecycle() {
      const s = scenario();
      const eventsApplied = [...s.events.slice(0, app.step), ...app.extraEvents];
      const res = QM.runEvents(eventsApplied);
      const attempted = res.illegal ? res.failedEvent
        : (app.step === s.events.length && app.extraEvents.length === 0 ? s.events[app.step] : null);
      const attemptedIllegal = attempted && !QM.can(res.state, attempted)
        ? (() => { try { QM.fire(res.state, attempted); return null; } catch (err) { return err.message; } })()
        : null;

      document.getElementById('lifecycle-state-badge').textContent = `current state: ${res.state}`;
      document.getElementById('lifecycle-state-badge').className =
        'badge ' + (res.state === 'CONFLICTED' || res.state === 'REJECTED' ? 'err'
          : res.state === 'RECONCILED' ? 'ok' : 'orange');

      renderGraph(res.state, res.history);

      document.getElementById('step-prev').disabled = res.history.length <= 1;
      document.getElementById('step-next').disabled = app.step >= s.events.length || app.extraEvents.length > 0;
      document.getElementById('step-counter').textContent =
        `scenario step ${app.step} / ${s.events.length}` + (app.extraEvents.length ? ` · +${app.extraEvents.length} manual` : '');

      const alertEl = document.getElementById('illegal-alert');
      if (res.illegal || attemptedIllegal) {
        alertEl.hidden = false;
        alertEl.innerHTML = `⛔ ILLEGAL TRANSITION · ${esc(res.error || attemptedIllegal)}`
          + (attempted ? ` <span class="muted">(attempted: ${esc(attempted)})</span>` : '');
      } else {
        alertEl.hidden = true;
      }

      const historyEl = document.getElementById('history');
      historyEl.innerHTML = res.history.map((entry, i) => {
        const baseSteps = Math.min(i, s.events.length);
        const extraIdx = i - s.events.length;
        const isCurrent = i === res.history.length - 1 && !attemptedIllegal;
        return `<li><button type="button" data-hist="${i}" class="${isCurrent ? 'current' : ''}">${esc(entry)}</button></li>`;
      }).join('') + (attemptedIllegal
        ? `<li><button type="button" class="attempt" disabled>${esc(attempted)} ✗</button></li>` : '');
      historyEl.querySelectorAll('[data-hist]').forEach(btn => {
        btn.addEventListener('click', () => {
          const i = Number(btn.dataset.hist);
          app.extraEvents = i > s.events.length ? app.extraEvents.slice(0, i - s.events.length) : [];
          app.step = Math.min(i, s.events.length);
          render();
        });
      });

      const legal = Object.entries(QM.TRANSITIONS[res.state] || {});
      const canExtend = app.step === s.events.length && !res.illegal && !attemptedIllegal;
      document.getElementById('event-buttons').innerHTML = legal.map(([ev, target]) =>
        `<button type="button" class="event-btn" data-event="${esc(ev)}" ${canExtend ? '' : 'disabled title="Finish scenario steps first"'}>
          ${esc(ev)} <span class="ev-target">→ ${esc(target)}</span></button>`).join('')
        + (legal.length === 0 ? '<span class="muted">Terminal state — no legal outgoing events.</span>' : '');
      document.querySelectorAll('[data-event]').forEach(btn => {
        btn.addEventListener('click', () => {
          app.extraEvents.push(btn.dataset.event);
          render();
        });
      });

      const rcpt = receiptState(eventsApplied);
      renderQMR(rcpt);
      renderLedger(rcpt, res);
    }

    function renderLedger(rcpt, lifecycleRes) {
      const cards = [];
      for (const e of rcpt.ledger) {
        cards.push(`<div class="receipt-card ${e.kind}">
          <div class="receipt-head">${badge(e.kind.toUpperCase() + ' 0x0B', e.kind === 'stale' ? 'orange' : 'ok')}
            <span class="muted">event: <code>${esc(e.event)}</code></span></div>
          <div class="receipt-kv">
            <div><span class="k">0x0B internal :</span> ${esc(e.block)}</div>
            <div><span class="k">RPC display  :</span> ${esc(QM.reverseHex(e.block))}</div>
            <div><span class="k">QMRHash      :</span> ${esc(e.hash)}</div>
            <div class="muted">${esc(e.note)}</div>
          </div>
        </div>`);
      }
      if (rcpt.activeFields) {
        const displayBlock = app.byteOrder === 'display'
          ? QM.reverseHex(rcpt.activeBlock) : rcpt.activeBlock;
        const hash = QM.qmrHash(applyByteOrder(rcpt.activeFields, app.byteOrder, QM));
        cards.push(`<div class="receipt-card ${rcpt.isFresh ? 'fresh' : ''}">
          <div class="receipt-head">${badge(rcpt.isFresh ? 'ACTIVE · FRESH RECEIPT' : 'ACTIVE · BLOCK A', rcpt.isFresh ? 'ok' : 'blue')}
            ${badge('state ' + lifecycleRes.state, 'orange')}</div>
          <div class="receipt-kv">
            <div><span class="k">0x0B (${esc(app.byteOrder)}) :</span> ${esc(displayBlock)}</div>
            <div><span class="k">RPC display  :</span> ${esc(QM.reverseHex(rcpt.activeBlock))}</div>
            <div><span class="k">QMRHash      :</span> ${esc(hash)}</div>
          </div>
        </div>`);
      } else {
        cards.push(`<div class="receipt-card stale">
          <div class="receipt-head">${badge('NO ACTIVE RECEIPT', 'err')}${badge('state ' + lifecycleRes.state, 'err')}</div>
          <div class="muted">The orphaned receipt above is retained for audit only; completion is withdrawn.
            Re-confirmation requires fresh verification and a fresh QMR bound to the new 0x0B.</div>
        </div>`);
      }
      const stale = rcpt.ledger.find(e => e.kind === 'stale');
      const fresh = rcpt.ledger.find(e => e.kind === 'fresh');
      if (stale && fresh) {
        cards.push(`<div class="compare-line">${badge('before / after 0x0B', 'orange')}
          <span class="muted">stale QMRHash ${esc(stale.hash)} → fresh QMRHash ${esc(fresh.hash)}</span>
          ${badge(stale.hash === fresh.hash ? 'IDENTICAL' : '0x0B CHANGE COVERED BY QMRHash',
            stale.hash === fresh.hash ? 'err' : 'ok')}</div>`);
      }
      document.getElementById('ledger').innerHTML = cards.join('');
    }

    // ---- controls ----------------------------------------------------------
    document.querySelectorAll('#order-toggle button').forEach(btn => {
      btn.addEventListener('click', () => {
        app.byteOrder = btn.dataset.order;
        render();
      });
    });
    document.getElementById('step-prev').addEventListener('click', () => {
      if (app.extraEvents.length) app.extraEvents.pop();
      else if (app.step > 0) app.step--;
      render();
    });
    document.getElementById('step-next').addEventListener('click', () => {
      if (app.step < scenario().events.length) { app.step++; render(); }
    });
    document.getElementById('step-reset').addEventListener('click', () => {
      app.step = 0;
      app.extraEvents = [];
      render();
    });

    function render() {
      renderScenarios();
      renderBrief();
      renderMSE();
      renderLifecycle();
    }

    // Boot with the published vector at step 0? Show final step to present the
    // live published receipt immediately; user can step back through the path.
    app.step = scenario().events.length;
    render();
  }).catch(err => {
    document.getElementById('engine-badge').textContent = 'engine failed';
    document.getElementById('scenario-brief').innerHTML =
      `<h2>Engine load error</h2><p class="muted">${esc(err.message)}</p>`;
    console.error(err);
  });
})();
