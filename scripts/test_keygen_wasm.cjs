// End-to-end: the real Go WASM creates one encrypted identity and signs two
// separate APK builds with the same selected certificate.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const zlib = require('node:zlib');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const root = path.resolve(process.argv[2] || 'dist/web');
const assets = JSON.parse(fs.readFileSync(path.join(root, 'build-info.json'))).browser_assets;
const source = url => fs.readFileSync(path.join(root, url.replace(/^\//, '')), 'utf8');
const contexts = [];
class Worker {
  constructor(url) {
    assert.ok([assets['signing-key-worker.js'], assets['wasm-worker.js']].includes(url));
    this.url = url; this.dead = false; this.timers = new Set();
  }
  terminate() { this.dead = true; for (const timer of this.timers) clearTimeout(timer); }
  postMessage(data) {
    queueMicrotask(() => {
      if (this.dead) return;
      const scope = { console, Blob, Uint8Array, Uint32Array, DataView, ArrayBuffer, TextEncoder, TextDecoder, performance, WebAssembly, crypto: crypto.webcrypto,
        fetch: async url => {
          assert.equal(url, assets['analyzer.wasm.gz'], 'only static engine requests may leave the worker');
          return new Response(zlib.gunzipSync(fs.readFileSync(path.join(root, url.slice(1)))), { headers: { 'Content-Type': 'application/wasm' } });
        },
        setTimeout: (fn, ms) => { const timer = setTimeout(fn, ms); this.timers.add(timer); return timer; }, clearTimeout,
        postMessage: message => { if (!this.dead) this.onmessage?.({ data: message }); },
      };
      scope.self = scope;
      const context = vm.createContext(scope);
      contexts.push(context);
      scope.importScripts = (...urls) => { for (const url of urls) vm.runInContext(source(url), context); };
      vm.runInContext(source(this.url), context);
      Promise.resolve(scope.onmessage({ data })).catch(() => this.onerror?.({ message: 'Key test worker failed.' }));
    });
  }
}

function frame() {
  const messages = [], listeners = [];
  let finish;
  const origin = 'https://ide.mega-analyzer.lol';
  const parent = { postMessage(message, target) {
    if (target !== origin) return;
    messages.push(message);
    if (/^apked:(?:keygen|build)-(?:result|error)$/.test(message.type)) finish?.(message);
  } };
  const scope = { location: { origin: 'https://mega-analyzer.lol' }, parent, File, Worker, Uint8Array, TextEncoder, setTimeout, clearTimeout,
    addEventListener(type, listener) { if (type === 'message') listeners.push(listener); } };
  scope.window = scope;
  vm.runInNewContext(source(assets['ide-build.js']), scope);
  assert.equal(messages[0].type, 'apked:build-ready');
  return { messages, async run(data) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(Error('Real WASM key generation/build timed out.')), 120000);
      finish = message => { clearTimeout(timer); resolve(message); };
      for (const listener of listeners) listener({ source: parent, origin, data });
    });
  } };
}

function storedZip(files) {
  const chunks = [], central = []; let offset = 0;
  for (const [name, raw] of files) {
    const data = Buffer.from(raw), filename = Buffer.from(name); let crc = 0xffffffff;
    for (const byte of data) { crc ^= byte; for (let k = 0; k < 8; k++) crc = crc & 1 ? 0xedb88320 ^ (crc >>> 1) : crc >>> 1; }
    crc = (crc ^ 0xffffffff) >>> 0;
    const local = Buffer.alloc(30 + filename.length); local.writeUInt32LE(0x04034b50); local.writeUInt16LE(20, 4); local.writeUInt32LE(crc, 14); local.writeUInt32LE(data.length, 18); local.writeUInt32LE(data.length, 22); local.writeUInt16LE(filename.length, 26); filename.copy(local, 30);
    const directory = Buffer.alloc(46 + filename.length); directory.writeUInt32LE(0x02014b50); directory.writeUInt16LE(20, 4); directory.writeUInt16LE(20, 6); directory.writeUInt32LE(crc, 16); directory.writeUInt32LE(data.length, 20); directory.writeUInt32LE(data.length, 24); directory.writeUInt16LE(filename.length, 28); directory.writeUInt32LE(offset, 42); filename.copy(directory, 46);
    central.push(directory); chunks.push(local, data); offset += local.length + data.length;
  }
  const end = Buffer.alloc(22); end.writeUInt32LE(0x06054b50); end.writeUInt16LE(files.size, 8); end.writeUInt16LE(files.size, 10); end.writeUInt32LE(central.reduce((sum, part) => sum + part.length, 0), 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...chunks, ...central, end]);
}

(async () => {
  const f = frame();
  const password = 'test-keygen-password-2026';
  const key = await f.run({ type: 'apked:keygen', name: 'WASM generated identity', password, bits: 2048 });
  assert.equal(key.type, 'apked:keygen-result', JSON.stringify(key));
  assert.match(key.fingerprint, /^[a-f0-9]{64}$/);
  assert.ok(key.bytes.byteLength > 1024 && key.bytes.byteLength < 4 * 1024 * 1024);
  assert.ok(!Buffer.from(key.bytes).includes(Buffer.from(password)), 'identity must be password-encrypted');
  const keystore = new File([key.bytes], 'generated-key.p12', { type: 'application/x-pkcs12' });
  const project = new File([storedZip(new Map([
    ['AndroidManifest.xml', '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="example.keygen"><uses-sdk android:minSdkVersion="21"/><application android:label="Keygen test"/></manifest>'],
    ['smali/example/Value.smali', '.class public Lexample/Value;\n.super Ljava/lang/Object;\n.method public static value()I\n.locals 1\nconst/4 v0, 7\nreturn v0\n.end method\n'],
  ]))], 'keygen-project.zip');
  for (let i = 0; i < 2; i++) {
    const before = f.messages.length;
    const apk = await f.run({ type: 'apked:build', file: project, filename: `keygen-${i}.apk`, format: 'apk', compression: 6, signing: { keystore, password } });
    assert.equal(apk.type, 'apked:build-result', JSON.stringify(apk));
    const bytes = Buffer.from(apk.bytes);
    assert.equal(bytes.readUInt32LE(), 0x04034b50);
    assert.ok(bytes.includes(Buffer.from('classes.dex')));
    const logs = f.messages.slice(before).filter(message => message.type === 'apked:build-log').map(message => message.line).join('\n');
    assert.match(logs, /APK_SIGNED_USER_KEY_VERIFIED/);
    assert.ok(logs.includes(key.fingerprint.slice(0, 16)), 'both APKs must use the selected generated identity');
    assert.doesNotMatch(logs, /APK_SIGNED_DEBUG_/);
    assert.ok(!logs.includes(password));
    if (process.env.MEGA_KEYGEN_TEST_OUTPUT) {
      fs.mkdirSync(process.env.MEGA_KEYGEN_TEST_OUTPUT, { recursive: true });
      fs.writeFileSync(path.join(process.env.MEGA_KEYGEN_TEST_OUTPUT, apk.name), bytes);
    }
  }
  if (process.env.MEGA_KEYGEN_TEST_OUTPUT) fs.writeFileSync(path.join(process.env.MEGA_KEYGEN_TEST_OUTPUT, 'generated-key.p12'), Buffer.from(key.bytes));
  console.log('PASS: real Go WASM generated an encrypted PKCS#12 identity and signed two APKs with the same verified v1/v2/v3 certificate.');
  process.exit(0);
})().catch(error => { console.error(error.stack); process.exit(1); });
