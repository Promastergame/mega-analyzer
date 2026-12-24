"use strict";

// A document on the analyzer origin keeps the WASM worker same-origin even
// when APK Editor is hosted on its own subdomain. The archive stays in this
// browser; only static worker assets are fetched over the network.
(() => {
  const analyzer = location.origin;
  // Deployed analyzer origins: the custom .lol domain is flagged by
  // some AV web filters on reputation alone, so the Netlify default
  // origin is an equal first-class deployment (same site, same build).
  const deployedOrigins = [
    "https://mega-analyzer.lol",
    "https://mega-analyzer.netlify.app",
    "https://ide.mega-analyzer.lol",
  ];
  const allowed = deployedOrigins.includes(analyzer)
    ? deployedOrigins
    : analyzer === "http://127.0.0.1:18746"
      ? ["http://127.0.0.1:18746", "http://127.0.0.1:18747"]
      : [];
  if (window.parent === window || !allowed.length) return;

  const projectLimit = 512 * 1024 * 1024;
  const timeoutSeconds = 300;
  const send = (origin, type, fields = {}, transfer = []) =>
    window.parent.postMessage({ type: `apked:build-${type}`, ...fields }, origin, transfer);
  const sendKey = (origin, type, fields = {}, transfer = []) =>
    window.parent.postMessage({ type: `apked:keygen-${type}`, ...fields }, origin, transfer);
  let active = false;
  let cancelActive;
  window.addEventListener("pagehide", () => cancelActive?.());

  window.addEventListener("message", event => {
    const { source, origin, data } = event;
    if (source !== window.parent || !allowed.includes(origin)) return;
    if (data?.type === "apked:keygen-cancel") {
      if (cancelActive?.keygen) cancelActive();
      return;
    }
    if (data?.type !== "apked:keygen" || active) return;
    const { name, password, bits } = data;
    const passwordBytes = typeof password === "string" ? new TextEncoder().encode(password).length : 0;
    if (typeof name !== "string" || !name.trim() || Array.from(name.trim()).length > 80 || /\p{Cc}/u.test(name) ||
        typeof password !== "string" || passwordBytes < 8 || passwordBytes > 1024 || (bits !== 2048 && bits !== 3072)) {
      sendKey(origin, "error", { message: "Invalid signing key settings." });
      return;
    }
    let worker;
    try { worker = new Worker("/static/signing-key-worker.js"); }
    catch { sendKey(origin, "error", { message: "Could not start local key generation." }); return; }
    active = true;
    const close = () => {
      clearTimeout(timer);
      worker.onmessage = worker.onerror = worker.onmessageerror = null;
      worker.terminate();
      active = false;
      cancelActive = undefined;
    };
    close.keygen = true;
    cancelActive = close;
    const fail = message => { close(); sendKey(origin, "error", { message }); };
    const timer = setTimeout(() => fail("Signing key generation timed out."), 120000);
    worker.onmessage = ({ data: result }) => {
      if (result?.type === "error") { fail(result.error || "Could not create the signing key."); return; }
      if (result?.type !== "key-result") return;
      if (!(result.bytes instanceof Uint8Array) || !result.bytes.byteLength || result.bytes.byteLength > 4 * 1024 * 1024 ||
          typeof result.fingerprint !== "string" || !/^[a-f0-9]{64}$/.test(result.fingerprint)) {
        fail("The key generator returned an invalid identity.");
        return;
      }
      const bytes = result.bytes.byteOffset === 0 && result.bytes.byteLength === result.bytes.buffer.byteLength
        ? result.bytes.buffer : result.bytes.slice().buffer;
      close();
      sendKey(origin, "result", { bytes, fingerprint: result.fingerprint }, [bytes]);
    };
    worker.onerror = () => fail("The local key generator stopped unexpectedly.");
    worker.onmessageerror = () => fail("Could not read the generated signing key.");
    try { worker.postMessage({ name: name.trim(), password, bits }); }
    catch { fail("Could not send settings to the local key generator."); }
  });

  function outputName(file, format) {
    const stem = file.name.replace(/(?:\.(?:apk|xapk))?\.zip$/i, "").replace(/[^\p{L}\p{N}_-]+/gu, "_");
    const encoder = new TextEncoder();
    let clean = "", count = 0, bytes = 0;
    for (const rune of stem) {
      const size = encoder.encode(rune).byteLength;
      if (++count > 80 || bytes + size > 160) break;
      clean += rune;
      bytes += size;
    }
    if (/^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])$/i.test(clean)) clean = "_" + clean;
    return `${clean || "app"}.${format}`;
  }

  function validFilename(name, format) {
    if (typeof name !== "string") return false;
    const base = name.slice(0, -format.length - 1);
    return name.endsWith(`.${format}`) && name.length > format.length + 1 &&
      base === base.trim() && !/\.$/.test(base) &&
      new TextEncoder().encode(name).byteLength <= 180 && !/[\x00-\x1f\x7f-\x9f<>:"/\\|?*]/.test(name) &&
      name === name.trim() && !/[. ]$/.test(name) && !/^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)/i.test(name);
  }

  window.addEventListener("message", event => {
    const { source, origin, data } = event;
    if (source !== window.parent || !allowed.includes(origin) || data?.type !== "apked:build") return;
    if (active) return;
    const { file, filename, format = "apk", compression, signing, allowSignerChange } = data;
    if (!(file instanceof File) || !/\.zip$/i.test(file.name) || !file.size || file.size > projectLimit ||
        (format !== "apk" && format !== "xapk")) {
      send(origin, "error", { message: "Invalid project archive or package format." });
      return;
    }
    if (compression !== undefined && (!Number.isInteger(compression) || compression < 0 || compression > 9)) {
      send(origin, "error", { message: "Compression level must be an integer from 0 to 9." });
      return;
    }
    if (signing !== undefined && (!signing || !(signing.keystore instanceof File) ||
        !/\.(?:p12|pfx)$/i.test(signing.keystore.name) || !signing.keystore.size || signing.keystore.size > 8 * 1024 * 1024 ||
        typeof signing.password !== "string" || signing.password.length > 1024)) {
      send(origin, "error", { message: "Invalid PKCS#12 signing key or password." });
      return;
    }
    if (allowSignerChange !== undefined && typeof allowSignerChange !== "boolean") {
      send(origin, "error", { message: "Invalid signer change option." });
      return;
    }
    if (filename !== undefined && !validFilename(filename, format)) {
      send(origin, "error", { message: "Invalid package filename." });
      return;
    }
    const name = filename === undefined ? outputName(file, format) : filename;
    const flags = ["-apk-name", name];
    if (compression !== undefined) flags.push("-compression-level", String(compression));
    if (signing) flags.push("-sign-pkcs12", "/credentials/signing.p12");
    if (signing && allowSignerChange === true) flags.push("-allow-signer-change");
    let worker;
    try {
      worker = new Worker("/static/wasm-worker.js");
    } catch (error) {
      send(origin, "error", { message: error.message || "Could not start the build worker." });
      return;
    }
    active = true;
    let lastError;
    const close = () => {
      clearTimeout(timer);
      worker.onmessage = worker.onerror = worker.onmessageerror = null;
      worker.terminate();
      active = false;
      cancelActive = undefined;
    };
    cancelActive = close;
    const fail = message => {
      close();
      send(origin, "error", { message });
    };
    const timer = setTimeout(() => fail("The Mega Analyzer build timed out."), timeoutSeconds * 1000 + 2000);
    worker.onmessage = ({ data: result }) => {
      if (result.type === "log") {
        if (/error|failed/i.test(result.line)) lastError = result.line;
        send(origin, "log", { line: result.line });
      } else if (result.type === "error") {
        fail(result.error || "The Mega Analyzer build failed.");
      } else if (result.type === "done") {
        if (result.code !== 0) {
          fail(lastError || `The Mega Analyzer build failed (exit code ${result.code}).`);
          return;
        }
        const artifact = result.files?.find(file => file.path === name);
        if (!(artifact?.bytes instanceof Uint8Array) || !artifact.bytes.byteLength) {
          fail("Mega Analyzer returned no APK or XAPK.");
          return;
        }
        const bytes = artifact.bytes.byteOffset === 0 && artifact.bytes.byteLength === artifact.bytes.buffer.byteLength
          ? artifact.bytes.buffer : artifact.bytes.slice().buffer;
        close();
        send(origin, "result", { name, bytes }, [bytes]);
      }
    };
    worker.onerror = event => fail(event.message || "The build worker stopped unexpectedly.");
    worker.onmessageerror = () => fail("Could not read the build result.");
    try {
      worker.postMessage({ mode: "build", files: [file], flags, signing, output: "/results", workers: 1, timeout: timeoutSeconds });
    } catch (error) {
      fail(error.message || "Could not send the project to the build worker.");
    }
  });

  for (const origin of allowed) send(origin, "ready");
})();
