// Key generation must remain a local, origin-checked operation whose only
// output is an encrypted identity, never files from the WASM virtual filesystem.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const root = path.resolve(__dirname, '..');
const source = name => fs.readFileSync(path.join(root, 'web/wasm', name), 'utf8');
const identity = { name: 'Owner name', password: 'ephemeral-password', bits: 2048 };
const fingerprint = 'a'.repeat(64);

function frame() {
  const messages = [], workers = [], listeners = new Map();
  const parent = { postMessage(message, origin, transfer) { messages.push({ message, origin, transfer }); } };
  class Worker {
    constructor(url) { this.url = url; workers.push(this); }
    postMessage(job) { this.job = job; }
    terminate() { this.stopped = true; }
  }
  const scope = { location: { origin: 'https://mega-analyzer.lol' }, parent, File, Worker, Uint8Array, TextEncoder,
    setTimeout, clearTimeout, addEventListener(type, listener) { listeners.set(type, [...listeners.get(type) || [], listener]); } };
  scope.window = scope;
  vm.runInNewContext(source('ide-build.js'), scope);
  return { messages, workers, dispatch(data, origin = 'https://ide.mega-analyzer.lol', sender = parent) {
    for (const receive of listeners.get('message')) receive({ source: sender, origin, data });
  }, hide() { for (const callback of listeners.get('pagehide')) callback(); } };
}

async function worker(job) {
  const messages = [];
  let request, environment, fetches = 0;
  const heap = new ArrayBuffer(128);
  const scope = { Blob, Uint8Array, ArrayBuffer, TextEncoder, TextDecoder, setTimeout, clearTimeout,
    fetch: async url => { assert.equal(url, '/static/analyzer.wasm.gz'); fetches++; return { ok: true, clone() { return this; } }; },
    WebAssembly: { compileStreaming: async () => ({}), instantiate: async () => ({ exports: { mem: { buffer: heap } } }) },
    postMessage(message, transfer) { messages.push({ message, transfer }); },
    Go: class { run() { environment = this.env; return Promise.resolve(); } },
    megaCreateSigningKey(value) {
      request = JSON.parse(value);
      scope.megaSigningKeyDone(new Uint8Array([48, 3, 1, 2, 3]), fingerprint, '');
      return true;
    },
  };
  scope.self = scope;
  const context = vm.createContext(scope);
  scope.importScripts = url => {
    if (url === '/static/memfs.js') vm.runInContext(source('memfs.js'), context);
    else assert.equal(url, '/static/wasm_exec.js');
  };
  vm.runInContext(source('signing-key-worker.js'), context);
  await scope.onmessage({ data: job });
  return { scope, messages, request, environment, fetches, heap };
}

(async () => {
  const f = frame();
  const request = { type: 'apked:keygen', ...identity };
  f.dispatch(request, 'https://foreign.test');
  f.dispatch(request, undefined, {});
  assert.equal(f.workers.length, 0, 'foreign origins and windows cannot generate keys');
  for (const invalid of [{ password: 'short' }, { password: 'x'.repeat(1025) }, { password: null },
    { name: '' }, { name: 'a\n' }, { name: 'x'.repeat(81) }, { bits: 1024 }, { bits: '2048' }]) {
    f.dispatch({ ...request, ...invalid });
    assert.equal(f.messages.at(-1).message.type, 'apked:keygen-error');
  }
  assert.equal(f.workers.length, 0);
  f.dispatch(request);
  const w = f.workers[0];
  assert.equal(w.url, '/static/signing-key-worker.js');
  assert.deepEqual(JSON.parse(JSON.stringify(w.job)), identity);
  assert.equal(w.job.flags, undefined, 'password must never be a CLI flag');
  assert.equal(w.job.files, undefined, 'generation has no project inputs');
  w.onmessage({ data: { type: 'key-result', bytes: new Uint8Array([48, 3, 1, 2, 3]), fingerprint } });
  const result = f.messages.at(-1);
  assert.equal(result.message.type, 'apked:keygen-result');
  assert.equal(result.transfer[0], result.message.bytes);
  assert.equal(result.origin, 'https://ide.mega-analyzer.lol');
  assert.ok(w.stopped);
  assert.ok(!JSON.stringify(f.messages).includes(identity.password));

  f.dispatch(request);
  f.dispatch({ type: 'apked:keygen-cancel' }, 'https://foreign.test');
  assert.ok(!f.workers[1].stopped, 'foreign cancel cannot interrupt key generation');
  f.dispatch({ type: 'apked:keygen-cancel' });
  assert.ok(f.workers[1].stopped);
  f.dispatch(request);
  f.hide();
  assert.ok(f.workers[2].stopped, 'document closure must terminate the key worker');

  const run = await worker(identity);
  assert.deepEqual(run.request, identity);
  assert.equal(run.fetches, 1, 'only static engine download is allowed');
  assert.equal(run.messages[0].message.type, 'key-result');
  assert.notEqual(run.messages[0].message.bytes.buffer, run.heap, 'never transfer the WASM heap');
  assert.equal(run.scope.fs.takeSnapshot('/').length, 0, 'generation must not create any virtual files');
  assert.ok(!JSON.stringify(run.messages).includes(identity.password));
  assert.ok(!JSON.stringify(run.environment).includes(identity.password));
  await assert.rejects(run.scope.fetch('https://remote.test/upload'), /disabled/);
  const invalid = await worker({ ...identity, password: 'short' });
  assert.equal(invalid.fetches, 0);
  assert.equal(invalid.request, undefined);
  assert.equal(invalid.messages.at(-1).message.type, 'error');
  console.log('IDE key generation: origin checks, validation, cancellation, private worker and encrypted output passed.');
})().catch(error => { console.error(error); process.exitCode = 1; });
