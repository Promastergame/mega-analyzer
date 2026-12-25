"use strict";
importScripts("/static/memfs.js");

// This dedicated worker produces an encrypted PKCS#12 identity entirely in
// memory. No key data or passwords become project files, logs or fetch bodies.
self.onmessage = async ({ data }) => {
  self.onmessage = null;
  const engineFetch = self.fetch.bind(self);
  self.fetch = async () => { throw Error("Network access is disabled during signing key generation."); };
  const fail = message => self.postMessage({ type: "error", error: message });
  try {
    const { name, password, bits } = data || {};
    const passwordBytes = typeof password === "string" ? new TextEncoder().encode(password).length : 0;
    if (typeof name !== "string" || !name.trim() || Array.from(name.trim()).length > 80 || /\p{Cc}/u.test(name) ||
        typeof password !== "string" || passwordBytes < 8 || passwordBytes > 1024 || (bits !== 2048 && bits !== 3072)) {
      throw Error("Invalid signing key settings.");
    }
    const fs = new MegaMemoryFS(() => {});
    self.fs = fs;
    self.process = fs.process();
    self.path = { resolve: (...parts) => fs.resolve(...parts) };
    importScripts("/static/wasm_exec.js");
    const go = new Go();
    go.env = { HOME: "/home", XDG_CONFIG_HOME: "/config", TMPDIR: "/tmp", MEGA_ANALYZER_NO_BROWSER: "1" };
    const response = await engineFetch("/static/analyzer.wasm.gz");
    if (!response.ok) throw Error("Could not load the local key generation engine.");
    let engine;
    if (WebAssembly.compileStreaming) {
      try { engine = await WebAssembly.compileStreaming(response.clone()); } catch { /* MIME fallback. */ }
    }
    if (!engine) engine = await WebAssembly.compile(await response.arrayBuffer());
    const instance = await WebAssembly.instantiate(engine, go.importObject);
    self.megaSigningKeyDone = (bytes, fingerprint, error) => {
      if (error) { fail(error); return; }
      if (!(bytes instanceof Uint8Array) || !bytes.byteLength || bytes.byteLength > 4 * 1024 * 1024 ||
          typeof fingerprint !== "string" || !/^[a-f0-9]{64}$/.test(fingerprint)) {
        fail("The key generator returned an invalid identity.");
        return;
      }
      // Go's JS copy has its own buffer. Transfer only that identity, never
      // the WASM heap, which also contains the unencrypted private key.
      const result = bytes.slice();
      self.postMessage({ type: "key-result", bytes: result, fingerprint }, [result.buffer]);
    };
    go.run(instance).catch(() => fail("The local key generation engine stopped unexpectedly."));
    if (typeof self.megaCreateSigningKey !== "function" ||
        !self.megaCreateSigningKey(JSON.stringify({ name: name.trim(), password, bits }))) {
      throw Error("The local engine does not support signing key generation.");
    }
  } catch (error) {
    fail(error instanceof Error ? error.message : "Could not create the signing key.");
  }
};
