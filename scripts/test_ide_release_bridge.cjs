// Protocol checks for release preferences and ephemeral signing credentials.
// The full WASM smoke test exercises the resulting APK bytes separately.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const root = path.resolve(__dirname, '..');
const source = name => fs.readFileSync(path.join(root, 'web/wasm', name), 'utf8');

function frame() {
  const messages = [], workers = [];
  const listeners = [];
  const parent = { postMessage(message) { messages.push(message); } };
  class Worker {
    constructor() { workers.push(this); }
    postMessage(job) { this.job = job; }
    terminate() { this.stopped = true; }
  }
  const scope = { location: { origin: 'https://mega-analyzer.lol' }, parent, File, Worker, Uint8Array, TextEncoder,
    setTimeout, clearTimeout, addEventListener(type, listener) { if (type === 'message') listeners.push(listener); else assert.equal(type, 'pagehide'); } };
  scope.window = scope;
  vm.runInNewContext(source('ide-build.js'), scope);
  const dispatch = (extra, origin = 'https://ide.mega-analyzer.lol', sender = parent) => listeners.forEach(receive => receive({
    source: sender, origin, data: { type: 'apked:build', file: new File(['project'], 'project.apk.zip'), format: 'apk', ...extra },
  }));
  return { messages, workers, parent, dispatch };
}

async function worker(job) {
  const messages = [];
  let command, environment;
  const scope = { Blob, Uint8Array, TextDecoder, setTimeout, clearTimeout, fetch: async () => { throw Error('Unexpected network request'); },
    WebAssembly: { instantiate: async () => ({ exports: { mem: { buffer: new ArrayBuffer(8) } } }) },
    postMessage(message) { messages.push(message); },
    Go: class {
      run() { environment = this.env; return Promise.resolve(); }
    },
    megaRun(value) { command = JSON.parse(value); return true; },
  };
  scope.self = scope;
  const context = vm.createContext(scope);
  scope.importScripts = name => {
    if (name === '/static/memfs.js') vm.runInContext(source('memfs.js'), context);
    else assert.equal(name, '/static/wasm_exec.js');
  };
  vm.runInContext(source('worker.js'), context);
  await scope.onmessage({ data: { ...job, engine: {} } });
  return { scope, messages, command, environment };
}

(async () => {
  const signing = { keystore: new File(['test-key-bytes'], 'my-key.p12'), password: 'local-test-secret' };
  const f = frame();
  assert.equal(f.messages[0].type, 'apked:build-ready');
  f.dispatch({}, 'https://foreign.test');
  f.dispatch({}, undefined, {});
  assert.equal(f.workers.length, 0, 'untrusted frames must not start a worker');

  for (const compression of [-1, 10, 0.5, '9', NaN, null]) {
    f.dispatch({ compression });
    assert.equal(f.messages.at(-1).type, 'apked:build-error');
  }
  for (const filename of ['../app.apk', 'CON.apk', '.apk', 'app.xapk', 'app.apk ', 'app..apk', 'app .apk', 'a\u0080.apk', 'my/app.apk', 'x'.repeat(181) + '.apk']) {
    f.dispatch({ filename });
    assert.equal(f.messages.at(-1).type, 'apked:build-error');
  }
  for (const invalid of [null, { ...signing, password: 7 }, { ...signing, keystore: new File([], 'empty.p12') },
    { ...signing, keystore: new File(['key'], 'legacy.jks') }, { ...signing, password: 'x'.repeat(1025) }]) {
    f.dispatch({ signing: invalid });
    assert.equal(f.messages.at(-1).type, 'apked:build-error');
  }
  assert.equal(f.workers.length, 0, 'invalid options must be rejected before a worker starts');
  f.dispatch({ filename: 'QA release 0.apk', compression: 9, signing, allowSignerChange: true });
  const w = f.workers[0];
  assert.equal(w.job.files.length, 1, 'key must not become a project input');
  assert.deepEqual(Array.from(w.job.flags), ['-apk-name', 'QA release 0.apk', '-compression-level', '9', '-sign-pkcs12', '/credentials/signing.p12', '-allow-signer-change']);
  assert.equal(w.job.signing.password, signing.password);
  assert.ok(!JSON.stringify(w.job.flags).includes(signing.password));
  w.onmessage({ data: { type: 'done', code: 0, files: [{ path: 'QA release 0.apk', bytes: new Uint8Array([80, 75, 3, 4]) }] } });
  assert.equal(f.messages.at(-1).type, 'apked:build-result');
  assert.equal(f.messages.at(-1).name, 'QA release 0.apk');
  assert.ok(w.stopped);

  const run = await worker(w.job);
  assert.equal(run.environment.ANALYZER_KEYSTORE_PASS, signing.password);
  assert.equal(run.command.targets.length, 1);
  assert.equal(run.command.targets[0], '/inputs/0/project.apk.zip');
  assert.equal(new TextDecoder().decode(run.scope.fs.get('/credentials/signing.p12').data), 'test-key-bytes');
  run.scope.fs.put('/results/project.apk', new Uint8Array([80, 75, 3, 4]));
  run.scope.megaDone(0);
  assert.deepEqual(Array.from(run.messages.at(-1).files, file => file.path), ['project.apk']);
  assert.ok(!JSON.stringify(run.messages).includes(signing.password));
  assert.ok(!JSON.stringify(run.command).includes(signing.password));
  const emptyPassword = await worker({ ...w.job, signing: { ...signing, password: '' } });
  assert.equal(emptyPassword.environment.ANALYZER_KEYSTORE_PASS, '');
  for (const extra of [{ mode: 'full' }, { output: '/' }, { signing: { ...signing, password: null } }]) {
    const invalid = await worker({ ...w.job, ...extra });
    assert.ok(!invalid.command, 'invalid credentials must not invoke the engine');
    assert.equal(invalid.messages.at(-1).type, 'error');
  }
  console.log('IDE release bridge: origin validation, compression, key isolation, passwords and results passed.');
})().catch(error => { console.error(error); process.exitCode = 1; });
