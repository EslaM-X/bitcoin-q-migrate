import { spawn } from 'node:child_process';
import assert from 'node:assert/strict';

const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const URL = 'file:///C:/REPO%20X/BITCOIN/docs/demo/index.html';
const PORT = 9333;
const profile = 'C:\\Users\\dell\\AppData\\Local\\Temp\\opencode\\edge-cdp-profile';

const proc = spawn(EDGE, [
  '--headless=new', '--disable-gpu', '--no-first-run', '--disable-extensions',
  `--remote-debugging-port=${PORT}`, `--user-data-dir=${profile}`, URL,
], { stdio: 'ignore' });

async function waitForTarget() {
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${PORT}/json`);
      const list = await r.json();
      const page = list.find(t => t.type === 'page' && t.url.includes('index.html'));
      if (page) return page;
    } catch (_) { /* not ready */ }
    await new Promise(r => setTimeout(r, 250));
  }
  throw new Error('Edge CDP target not found');
}

const target = await waitForTarget();
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
let id = 0;
const pending = new Map();
ws.onmessage = ev => {
  const msg = JSON.parse(ev.data);
  if (msg.id && pending.has(msg.id)) {
    const { resolve, reject } = pending.get(msg.id);
    pending.delete(msg.id);
    msg.error ? reject(new Error(msg.error.message)) : resolve(msg.result);
  }
};
function cdp(method, params = {}) {
  const n = ++id;
  return new Promise((resolve, reject) => {
    pending.set(n, { resolve, reject });
    ws.send(JSON.stringify({ id: n, method, params }));
  });
}
async function evalJS(expression) {
  const r = await cdp('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.text + ' ' + JSON.stringify(r.exceptionDetails.exception));
  return r.result.value;
}

// Wait for engine to boot
await evalJS('new Promise(r => setTimeout(r, 800))');
console.log('engine:', await evalJS("document.getElementById('engine-badge').textContent"));

const clickAndRead = `(id) => {
  document.querySelector('[data-scenario="' + id + '"]').click();
  return {
    verdict: document.getElementById('mse-verdict').innerText,
    errors: [...document.querySelectorAll('#mse-errors .badge.err')].map(e => e.textContent),
    state: document.getElementById('lifecycle-state-badge').textContent,
    hash: document.querySelector('#qmr-hash-box .hash-value.accent').textContent,
    illegal: document.getElementById('illegal-alert').hidden ? null : document.getElementById('illegal-alert').innerText,
    ledger: document.getElementById('ledger').innerText,
    history: document.getElementById('history').innerText,
    compare: document.getElementById('qmr-compare').innerText,
  };
}`;

const expectations = {
  published: { errors: [], verdictHas: 'PASSED', hash: 'e343a1e45daf9f59cb3fa2734cc66538f0cc7282219ddf9a1d2c54acc9e7ec70', state: 'RECONCILED' },
  bind: { errors: ['MSE-ERR-BIND-01'] },
  pol01: { errors: ['MSE-ERR-POL-01'] },
  'pol03-silent': { errors: ['MSE-ERR-POL-03'] },
  'pol03-explicit': { errors: [], verdictHas: 'PASSED' },
  'stf-safe': { errors: [], verdictHas: 'PASSED' },
  stf04: { errors: ['MSE-ERR-STF-04'] },
  stf05: { errors: ['MSE-ERR-STF-05'] },
  stf01: { errors: ['MSE-ERR-STF-01'] },
  'reorg-orphan': { errors: [], state: 'RECONCILED', ledgerHas: ['STALE 0x0B', 'ACTIVE · FRESH RECEIPT'] },
  'reorg-competing': { errors: [], state: 'CONFLICTED', ledgerHas: ['STALE 0x0B', 'NO ACTIVE RECEIPT'] },
  illegal: { errors: [], state: 'BROADCAST', illegalHas: 'illegal transition BROADCAST --verify_ok-->' },
};

for (const [id, exp] of Object.entries(expectations)) {
  const r = await evalJS(`(${clickAndRead})(${JSON.stringify(id)})`);
  assert.deepEqual(r.errors, exp.errors, `${id}: errors`);
  if (exp.verdictHas) assert.ok(r.verdict.includes(exp.verdictHas), `${id}: verdict`);
  if (exp.hash) assert.equal(r.hash, exp.hash, `${id}: hash`);
  if (exp.state) assert.ok(r.state.includes(exp.state), `${id}: state`);
  for (const s of exp.ledgerHas || []) assert.ok(r.ledger.includes(s), `${id}: ledger missing ${s}`);
  if (exp.illegalHas) assert.ok(r.illegal && r.illegal.includes(exp.illegalHas), `${id}: illegal alert`);
  console.log(`  ✓ ${id}: errors=[${r.errors}] ${r.state}`);
}

// Byte-order toggle on published vector
await evalJS("document.querySelector('[data-scenario=\"published\"]').click()");
const internalHash = await evalJS("document.querySelector('#qmr-hash-box .hash-value.accent').textContent");
await evalJS("document.querySelector('#order-toggle button[data-order=\"display\"]').click()");
const displayHash = await evalJS("document.querySelector('#qmr-hash-box .hash-value.accent').textContent");
const compareText = await evalJS("document.getElementById('qmr-compare').innerText");
assert.equal(internalHash, 'e343a1e45daf9f59cb3fa2734cc66538f0cc7282219ddf9a1d2c54acc9e7ec70');
assert.notEqual(displayHash, internalHash);
assert.ok(compareText.includes('MISMATCH') && compareText.includes('QMRHash CHANGED'));
console.log(`  ✓ byte-order toggle: ${internalHash.slice(0, 12)}… → ${displayHash.slice(0, 12)}…`);

// Stepper on reorg scenario
await evalJS("document.querySelector('[data-scenario=\"reorg-orphan\"]').click()");
const steps = await evalJS(`(() => {
  document.getElementById('step-reset').click();
  const out = [];
  for (let i = 0; i < 10; i++) {
    const next = document.getElementById('step-next');
    if (!next.disabled) next.click();
    out.push(document.getElementById('lifecycle-state-badge').textContent);
  }
  return out;
})()`);
assert.ok(steps.includes('current state: UNKNOWN') && steps.includes('current state: CONFLICTED') === false);
assert.equal(steps.at(-1), 'current state: RECONCILED');
console.log(`  ✓ reorg stepper: ${steps.join(' | ')}`);

ws.close();
proc.kill();
console.log('UI live verification: ALL PASS');
