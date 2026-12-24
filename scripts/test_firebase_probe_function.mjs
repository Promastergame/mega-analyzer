// Contract test for web/site-check/functions/firebase-probe.mjs with a
// mocked global fetch (no live Firebase calls).
import handler from "../web/site-check/functions/firebase-probe.mjs";

let fetchCalls = [];
globalThis.fetch = async (url) => {
  fetchCalls.push(String(url));
  if (String(url).includes("firebaseio.com")) {
    return new Response(JSON.stringify({ users: {}, config: {} }), { status: 200 });
  }
  if (String(url).includes("firebaseremoteconfig.googleapis.com")) {
    return new Response(JSON.stringify({
      state: "UPDATE",
      templateVersion: 28,
      entries: {
        update_url: "https://cdn.example.net/payload.apk",
        plain: "hello",
      },
    }), { status: 200 });
  }
  throw new Error("unexpected fetch: " + url);
};

const req = (body, headers = {}) => new Request("https://mega-analyzer.netlify.app/api/firebase-probe", {
  method: "POST",
  headers: { "Content-Type": "application/json", ...headers },
  body: JSON.stringify(body),
});

// Happy path: RTDB public read + Remote Config fetched.
let res = await handler(req({
  dbUrl: "https://project-1d923.firebaseio.com",
  apiKey: "AIzaSyD-mock-firebase-key-1234567",
  projectNumber: "898367385324",
  appId: "1:898367385324:android:abcdef",
  packageName: "com.amiroid.a2048",
  certSha1: "FB83B816F9386660210DA6AA8DDECE0B18BE67BF",
}));
let data = await res.json();
if (data.rtdb?.status !== "public_read" || data.rtdb.keys.length !== 2) {
  throw new Error("rtdb contract: " + JSON.stringify(data.rtdb));
}
if (data.remoteConfig?.status !== "fetched" || data.remoteConfig.totalEntries !== 2) {
  throw new Error("remoteConfig contract: " + JSON.stringify(data.remoteConfig));
}
if (!data.remoteConfig.extractedUrls.includes("https://cdn.example.net/payload.apk")) {
  throw new Error("extractedUrls missing payload: " + JSON.stringify(data.remoteConfig.extractedUrls));
}

// SSRF shapes: evil host and userinfo must not reach fetch at all.
fetchCalls = [];
res = await handler(req({ dbUrl: "https://evil.example.com" }));
data = await res.json();
if (data.rtdb !== null) throw new Error("evil host must yield null rtdb: " + JSON.stringify(data.rtdb));
res = await handler(req({ dbUrl: "https://user@project-1d923.firebaseio.com" }));
data = await res.json();
if (data.rtdb !== null) throw new Error("userinfo host must yield null rtdb");
if (fetchCalls.length !== 0) throw new Error("SSRF-shaped inputs reached fetch: " + fetchCalls);

// Method guard.
res = await handler(new Request("https://mega-analyzer.netlify.app/api/firebase-probe", { method: "GET" }));
if (res.status !== 405) throw new Error("GET must be 405, got " + res.status);

console.log("PASS: firebase-probe function contract, SSRF rejection, method guard.");
