"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const { webcrypto } = require("node:crypto");

const source = fs.readFileSync("pkg/cmd/analyzer/web/assets/ide-handoff.js", "utf8");
const cacheName = "mega-analyzer-ide-transfer-v1";
const tick = () => new Promise(resolve => setImmediate(resolve));

function fixture(origin, options = {}) {
  const entries = new Map();
  const deleted = [];
  const opened = [];
  const assigned = [];
  const fetches = [];
  const listeners = [];
  const openedCaches = [];
  const keyOf = request => typeof request === "string" ? request : request.url;
  const cache = {
    async keys() { return [...entries.keys()].map(url => ({ url })); },
    async match(request) { return entries.get(keyOf(request))?.clone(); },
    async put(request, response) { entries.set(keyOf(request), response.clone()); },
    async delete(request) { deleted.push(keyOf(request)); return entries.delete(keyOf(request)); },
  };
  const label = { textContent: "Open in APK Editor" };
  const button = { disabled: false, querySelector: selector => selector === ".decode-action-label" ? label : null };
  const status = { textContent: "" };
  const window = {
    location: { origin, assign: url => assigned.push(url) },
    crypto: webcrypto,
    open(url, target) {
      opened.push({ url, target });
      return options.blockPopup ? null : {};
    },
    caches: {
      async open(name) {
        openedCaches.push(name);
        if (options.cacheError) throw Error("cache unavailable");
        return cache;
      },
    },
    async fetch(url) {
      fetches.push(url);
      if (options.fetchGate) await options.fetchGate;
      if (options.fetchError) throw Error("network unavailable");
      return new Response(new Blob([Uint8Array.from([0x50, 0x4b, 1, 2, 3])], { type: "application/zip" }), {
        status: options.fetchStatus ?? 200,
      });
    },
    addEventListener(type, callback) { listeners.push({ type, callback }); },
    removeEventListener() {},
  };
  vm.runInNewContext(source, { window, uiLang: options.language ?? "en", Uint8Array, Response, setTimeout, clearTimeout }, {
    filename: "ide-handoff.js",
  });
  return { window, cache, entries, deleted, opened, assigned, fetches, listeners, openedCaches, label, button, status };
}

async function complete(f) {
  for (let attempts = 0; attempts < 30 && f.button.disabled; attempts++) await tick();
  assert.equal(f.button.disabled, false, "handoff must restore the action after completion");
  assert.equal(f.label.textContent, "Open in APK Editor");
}

async function successfulTransfer(origin) {
  let release;
  const f = fixture(origin, { fetchGate: new Promise(resolve => { release = resolve; }) });
  const stale = origin + "/ide-transfer/" + "a".repeat(32);
  const recent = origin + "/ide-transfer/" + "b".repeat(32);
  f.entries.set(stale, new Response("expired", { headers: { "X-Mega-Created": String(Date.now() - 11 * 60 * 1000) } }));
  f.entries.set(recent, new Response("recent", { headers: { "X-Mega-Created": String(Date.now()) } }));

  f.window.openDecodedInIDE("job/7", "Песочница & sample", f.button, f.status);
  assert.equal(f.button.disabled, true);
  assert.equal(f.opened.length, 1, "the IDE tab must open synchronously before awaiting the archive");
  assert.equal(f.opened[0].target, "_blank");
  const url = new URL(f.opened[0].url, origin);
  assert.equal(url.origin, origin, "both production and local handoffs must stay on the analyzer origin");
  assert.equal(url.pathname, "/ide/");
  assert.equal(url.search, "", "the project is identified by a fragment, not query parameters");
  const token = /^#project=([a-f0-9]{32})$/.exec(url.hash)?.[1];
  assert.ok(token, "each project transfer needs an unpredictable 128-bit ticket");
  const key = origin + "/ide-transfer/" + token;
  assert.equal(f.entries.has(key), false, "no partial archive may appear in the cache");

  f.window.openDecodedInIDE("duplicate", "duplicate", f.button, f.status);
  assert.equal(f.opened.length, 1, "double clicks must not start a second handoff");
  release();
  await complete(f);
  assert.deepEqual(f.openedCaches, [cacheName]);
  assert.deepEqual(f.fetches, ["/api/artifacts/job%2F7/archive.zip"]);
  assert.equal(f.entries.has(stale), false, "expired transfer archives must be removed");
  assert.equal(f.entries.has(recent), true, "other current transfers must remain available");
  assert.ok(f.deleted.includes(stale));
  const archive = await f.cache.match(key);
  assert.ok(archive);
  assert.equal(archive.headers.get("Content-Type"), "application/zip");
  assert.equal(archive.headers.get("X-Mega-Project"), encodeURIComponent("Песочница & sample"));
  assert.equal(archive.headers.has("X-Mega-Failed"), false);
  assert.ok(Math.abs(Date.now() - Number(archive.headers.get("X-Mega-Created"))) < 5000);
  assert.deepEqual([...new Uint8Array(await archive.arrayBuffer())], [0x50, 0x4b, 1, 2, 3]);
  assert.equal(f.status.textContent, "ZIP sent to the editor.");
  assert.deepEqual(f.assigned, [], "a successfully opened popup must not navigate the source tab");
  assert.deepEqual(f.listeners, [], "same-origin transfer must not expose the old postMessage protocol");

  // The IDE consumes this exact token-scoped URL once and deletes it; another
  // transfer must use a fresh ticket rather than republishing the same URL.
  assert.equal(await f.cache.delete(key), true);
  assert.equal(await f.cache.match(key), undefined);
  f.window.openDecodedInIDE("job/8", "another", f.button, f.status);
  await complete(f);
  assert.notEqual(f.opened[1].url, f.opened[0].url);
  assert.equal(f.entries.has(key), false);
}

async function main() {
  for (const origin of ["https://mega-analyzer.lol", "http://127.0.0.1:18746"]) {
    await successfulTransfer(origin);

    const blocked = fixture(origin, { blockPopup: true });
    blocked.window.openDecodedInIDE("blocked", "project", blocked.button, blocked.status);
    await complete(blocked);
    assert.deepEqual(blocked.assigned, [blocked.opened[0].url], "a blocked popup must open the same /ide/ transfer in the source tab");
    const assigned = new URL(blocked.assigned[0], origin);
    assert.equal(assigned.origin, origin);
    assert.match(assigned.hash, /^#project=[a-f0-9]{32}$/);

    for (const failure of [{ fetchStatus: 404 }, { fetchError: true }]) {
      const failed = fixture(origin, failure);
      failed.window.openDecodedInIDE("missing", "project", failed.button, failed.status);
      await complete(failed);
      const token = new URL(failed.opened[0].url, origin).hash.slice("#project=".length);
      const marker = await failed.cache.match(origin + "/ide-transfer/" + token);
      assert.equal(marker.headers.get("X-Mega-Failed"), "1", "the waiting IDE needs a terminal failure marker instead of polling indefinitely");
      assert.ok(Number(marker.headers.get("X-Mega-Created")) > 0);
      assert.equal((await marker.blob()).size, 0, "a failed transfer must not impersonate a ZIP");
      assert.match(failed.status.textContent, /Could not open the project/);
      assert.deepEqual(failed.assigned, []);
    }
  }
  const cacheFailure = fixture("https://mega-analyzer.lol", { cacheError: true, language: "ru" });
  cacheFailure.window.openDecodedInIDE("job", "project", cacheFailure.button, cacheFailure.status);
  await complete(cacheFailure);
  assert.match(cacheFailure.status.textContent, /Не удалось передать проект/);
  assert.equal(cacheFailure.fetches.length, 0, "a missing cache must not read an archive that cannot be handed off");

  for (const origin of ["https://other.example", "https://ide.mega-analyzer.lol", "http://127.0.0.1:18747"]) {
    const untrusted = fixture(origin);
    assert.equal(untrusted.window.openDecodedInIDE, undefined, "untrusted origins must not expose the artifact handoff API");
    assert.deepEqual(untrusted.openedCaches, []);
    assert.deepEqual(untrusted.fetches, []);
  }
  process.stdout.write("IDE same-origin handoff: production/local URLs, ticket isolation, ZIP cache, expiry cleanup, popup fallback and failures passed.\n");
}

main().catch(error => { console.error(error); process.exitCode = 1; });
