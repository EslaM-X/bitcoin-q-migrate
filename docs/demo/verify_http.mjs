import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';

const root = process.cwd();
const srv = http.createServer((req, res) => {
  const p = path.join(root, req.url === '/' ? 'index.html' : req.url);
  fs.readFile(p, (e, d) => {
    if (e) { res.writeHead(404); res.end(); return; }
    const ext = path.extname(p);
    res.writeHead(200, { 'Content-Type': ext === '.js' ? 'text/javascript' : ext === '.css' ? 'text/css' : 'text/html' });
    res.end(d);
  });
});
await new Promise(r => srv.listen(9444, r));

const proc = spawn('C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', [
  '--headless=new', '--disable-gpu', '--no-first-run',
  '--user-data-dir=C:\\Users\\dell\\AppData\\Local\\Temp\\opencode\\edge-http-profile',
  '--remote-debugging-port=9445', 'http://127.0.0.1:9444/index.html',
], { stdio: 'ignore' });

try {
  let target;
  for (let i = 0; i < 60; i++) {
    try {
      const list = await (await fetch('http://127.0.0.1:9445/json')).json();
      target = list.find(t => t.type === 'page' && t.url.includes('9444'));
      if (target) break;
    } catch (_) {}
    await new Promise(r => setTimeout(r, 200));
  }
  assert.ok(target, 'target not found');
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise(r => { ws.onopen = r; });
  const res = await new Promise((resolve, reject) => {
    ws.onmessage = e => {
      const m = JSON.parse(e.data);
      if (m.id === 1) resolve(m.result);
    };
    ws.onerror = reject;
    ws.send(JSON.stringify({
      id: 1, method: 'Runtime.evaluate',
      params: {
        expression: `new Promise(r => setTimeout(() => r({
          engine: document.getElementById('engine-badge').textContent,
          hash: document.querySelector('#qmr-hash-box .hash-value.accent').textContent
        }), 800))`,
        returnByValue: true, awaitPromise: true,
      },
    }));
  });
  console.log(res.result.value);
  assert.ok(res.result.value.engine.includes('ES module'));
  assert.equal(res.result.value.hash, 'e343a1e45daf9f59cb3fa2734cc66538f0cc7282219ddf9a1d2c54acc9e7ec70');
  ws.close();
} finally {
  proc.kill();
  srv.close();
}
console.log('HTTP ES-module path: PASS');
