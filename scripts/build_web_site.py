"""Export the --web interface with the Go CLI running inside a Web Worker."""
import argparse
import hashlib
import gzip
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from generated_output import publish_generated, validate_output

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "pkg/cmd/analyzer/web/assets"

def source_fingerprint(env: dict) -> str:
    # Hash the actual js/wasm dependency inputs, including embedded assets.
    listing = subprocess.check_output(["go", "list", "-deps", "-json", "./pkg/cmd/analyzer"], cwd=ROOT, env=env, text=True)
    decoder, cursor, inputs = json.JSONDecoder(), 0, set()
    while cursor < len(listing):
        while cursor < len(listing) and listing[cursor].isspace(): cursor += 1
        if cursor == len(listing): break
        package, cursor = decoder.raw_decode(listing, cursor)
        directory = Path(package["Dir"])
        if not directory.is_relative_to(ROOT): continue
        for kind in ("GoFiles", "CgoFiles", "EmbedFiles", "SFiles", "HFiles"):
            inputs.update(directory / name for name in package.get(kind, []))
    digest = hashlib.sha256()
    for source in sorted(inputs):
        digest.update(source.relative_to(ROOT).as_posix().encode() + b"\0")
        digest.update(source.read_bytes())
    return digest.hexdigest()

def build(output: Path, prebuilt: Path | None = None, ide_dist: Path | None = None) -> None:
    output = validate_output(output, ROOT)
    output.parent.mkdir(parents=True, exist_ok=True)
    # Prebuilt files may live inside the previous output; read them before
    # replacing generated trees. Failed compilation leaves that output intact.
    with tempfile.TemporaryDirectory(prefix=".mega-web-", dir=output.parent) as folder:
        staging = Path(folder)
        build_staged(staging, prebuilt, ide_dist)
        trees = ("static", "netlify/functions") + (("ide",) if ide_dist else ())
        publish_generated(staging, output, trees, "build-info.json")
    print(f"Browser WASM site built in {output}")


def build_staged(output: Path, prebuilt: Path | None = None, ide_dist: Path | None = None) -> None:
    output.mkdir(parents=True, exist_ok=True)
    static = output / "static"
    static.mkdir(exist_ok=True)
    wasm = static / "analyzer.wasm"
    env = dict(os.environ, GOOS="js", GOARCH="wasm", CGO_ENABLED="0")
    source_hash = source_fingerprint(env)
    git_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    version = (ROOT / "VERSION").read_text().strip()
    build_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    link_flags = f"-s -w -X main.Version={version} -X main.BuildDate={build_date} -X main.CommitHash={git_commit}"
    if prebuilt:
        if not wasm.exists() or hashlib.sha256(prebuilt.read_bytes()).digest() != hashlib.sha256(wasm.read_bytes()).digest():
            shutil.copyfile(prebuilt, wasm)
    else:
        subprocess.run(["go", "build", "-trimpath", "-ldflags", link_flags, "-o", str(wasm), "./pkg/cmd/analyzer"], cwd=ROOT, env=env, check=True)
    rust_wasm = static / "gnn.wasm"
    weights = static / "gnn_weights.json"
    if prebuilt:
        shutil.copyfile(prebuilt.parent / "gnn.wasm", rust_wasm)
        shutil.copyfile(prebuilt.parent / "gnn_weights.json", weights)
    else:
        rust_env = dict(os.environ, RUSTFLAGS="-C target-feature=+simd128 -C panic=abort -C link-arg=--strip-all")
        subprocess.run(["cargo", "build", "--manifest-path", "rust/Cargo.toml", "-p", "omnisec-ml-gnn", "--lib", "--target", "wasm32-unknown-unknown", "--release"], cwd=ROOT, env=rust_env, check=True)
        shutil.copyfile(ROOT / "rust/target/wasm32-unknown-unknown/release/omnisec_ml_gnn.wasm", rust_wasm)
        shutil.copyfile(ROOT / "rust/gnn_weights.json", weights)
    goroot = Path(subprocess.check_output(["go", "env", "GOROOT"], text=True).strip())
    compressed = gzip.compress(wasm.read_bytes(), compresslevel=9, mtime=0)
    shutil.copyfile(goroot / "lib/wasm/wasm_exec.js", static / "wasm_exec.js")
    shutil.copyfile(goroot / "LICENSE", static / "Go-LICENSE.txt")
    shutil.copyfile(ROOT / "LICENSE", output / "LICENSE")
    shutil.copyfile(ROOT / "third-party/iced-x86/LICENSE.txt", static / "iced-x86-LICENSE.txt")
    shutil.copyfile(ROOT / "pkg/internal/apkloader/hermes_spec/LICENSE", static / "Hermes-LICENSE.txt")
    # Native browser signing imports these Go modules; ship their license texts.
    signing_notices = []
    for module, license_name in (("software.sslmate.com/src/go-pkcs12", "go-pkcs12-LICENSE.txt"),
                                 ("golang.org/x/crypto", "golang-x-crypto-LICENSE.txt")):
        dependency = json.loads(subprocess.check_output(["go", "list", "-m", "-json", module], cwd=ROOT, text=True))
        shutil.copyfile(Path(dependency["Dir"]) / "LICENSE", static / license_name)
        signing_notices.append(f'{module} {dependency["Version"]}: {license_name}')
    (static / "Signing-THIRD-PARTY-NOTICES.txt").write_text("\n".join(signing_notices) + "\n", encoding="utf-8")
    for name in ("app.css", "app.js", "site-check.css", "site-check.js", "ide-handoff.js", "workspace.css", "workspace.js", "workspace-preview.js",
                 "favicon.ico", "favicon-32.png", "apple-touch-icon.png"):
        shutil.copyfile(ASSETS / name, static / name)
    # Browsers request /favicon.ico at the site root; the SPA _redirects rule
    # would otherwise answer with index.html and no icon would ever appear.
    shutil.copyfile(ASSETS / "favicon.ico", output / "favicon.ico")
    page = (ASSETS / "index.html").read_text(encoding="utf-8")
    page = page.replace('<body>', '<body>\n' + (ROOT / "web/wasm/notice.html").read_text(encoding="utf-8"), 1)
    browser_assets = {}
    asset_headers = []

    def publish(name, content, mime, encoding=None):
        fingerprint = hashlib.sha256(content).hexdigest()[:24]
        filename = f"{fingerprint}-{name}"
        (static / filename).write_bytes(content)
        url = f"/static/{filename}"
        browser_assets[name] = url
        asset_headers.append(f"{url}\n  Content-Type: {mime}\n  Cache-Control: public, max-age=31536000, immutable\n"
                             + (f"  Content-Encoding: {encoding}\n" if encoding else ""))

    weights_compressed = gzip.compress(weights.read_bytes(), compresslevel=9, mtime=0)
    publish("analyzer.wasm.gz", compressed, "application/wasm", "gzip")
    publish("gnn.wasm.gz", gzip.compress(rust_wasm.read_bytes(), compresslevel=9, mtime=0), "application/wasm", "gzip")
    publish("gnn_weights.json.gz", weights_compressed, "application/json", "gzip")
    publish("wasm_exec.js", (static / "wasm_exec.js").read_bytes(), "text/javascript")
    for source, target in (("pool.js", "wasm-pool.js"), ("memfs.js", "memfs.js"), ("gnn.js", "gnn.js"),
                           ("worker.js", "wasm-worker.js"), ("zip-worker.js", "wasm-zip-worker.js"),
                           ("bridge.js", "wasm-bridge.js"), ("notice.js", "wasm-notice.js"),
                           ("signing-key-worker.js", "signing-key-worker.js"),
                           ("ide-build.js", "ide-build.js")):
        script = (ROOT / "web/wasm" / source).read_text(encoding="utf-8")
        for name, url in browser_assets.items():
            script = script.replace(f'"/static/{name}"', f'"{url}"')
        publish(target, script.encode(), "text/javascript")
    page = page.replace('<script src="/static/app.js" defer>',
                        f'<script src="{browser_assets["wasm-bridge.js"]}" defer></script>\n'
                        f'<script src="{browser_assets["wasm-notice.js"]}" defer></script>\n'
                        '<script src="/static/app.js" defer>', 1)
    (output / "index.html").write_text(page, encoding="utf-8")
    editor_headers = ""
    if ide_dist:
        editor_html = ide_dist / "index.html"
        editor_source_headers = (ide_dist / "_headers").read_text(encoding="utf-8")
        if not editor_html.is_file() or "Content-Security-Policy:" not in editor_source_headers:
            raise ValueError("Build the IDE with npm run build before including it in the site")
        editor_dir = output / "ide"
        editor_dir.mkdir(exist_ok=True)
        shutil.copyfile(editor_html, editor_dir / "index.html")
        # Netlify reads one root _headers file. Scope the editor's script hash
        # to its routes, leaving the analyzer's worker CSP on analyzer pages.
        editor_rules = "\n".join(line for line in editor_source_headers.splitlines() if line.startswith("  "))
        editor_headers = "\n".join(route + "\n" + editor_rules for route in ("/ide/", "/ide/index.html")) + "\n"
    build_frame = static / "ide-build.html"
    build_frame.write_text(
        '<!doctype html>\n<meta charset="utf-8">\n<title>Mega Analyzer package builder</title>\n'
        f'<script src="{browser_assets["ide-build.js"]}" defer></script>\n',
        encoding="utf-8",
    )
    # The analyzer UI stays unframeable. Scope its headers to the actual SPA
    # routes so the dedicated build frame can have its own frame-ancestors.
    routes = ("full", "decode", "build", "minecraft", "machine-code", "firmware", "diff",
              "js", "js-patch", "sandbox", "scan", "mitm", "site-check")
    route_paths = [f"/{route}{suffix}" for route in routes for suffix in ("", "/")]
    redirects = ["/api/* /not-found.txt 404!", "/netlify/* /not-found.txt 404!", "/package.json /not-found.txt 404!", "/package-lock.json /not-found.txt 404!", "/netlify.toml /not-found.txt 404!"] + [f"{path} /index.html 200" for path in route_paths]
    if ide_dist:
        redirects = ["/ide /ide/ 301"] + redirects
    (output / "_redirects").write_text("\n".join(redirects) + "\n", encoding="utf-8")
    (output / "not-found.txt").write_text("This route is unavailable. File analysis runs locally; website inspection uses the cloud functions.\n", encoding="utf-8")
    common_headers = """/*
  X-Content-Type-Options: nosniff
  Referrer-Policy: no-referrer
  Permissions-Policy: camera=(), microphone=(), geolocation=()
"""
    page_headers = """  X-Frame-Options: DENY
  Content-Security-Policy: default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'self'; frame-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'
"""
    frame_headers = """/static/ide-build.html
  Content-Type: text/html; charset=utf-8
  Cache-Control: no-cache
  Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'self'; frame-ancestors https://mega-analyzer.lol https://ide.mega-analyzer.lol; base-uri 'none'; object-src 'none'; form-action 'none'
"""
    core_asset_headers = """
/static/analyzer.wasm
  Content-Type: application/wasm
  Cache-Control: public, max-age=0, must-revalidate
/static/gnn.wasm
  Content-Type: application/wasm
  Cache-Control: public, max-age=0, must-revalidate
/static/gnn_weights.json
  Cache-Control: public, max-age=0, must-revalidate
"""
    (output / "_headers").write_text(
        common_headers + "\n".join(path + "\n" + page_headers for path in ("/", "/index.html", *route_paths))
        + "\n" + editor_headers + frame_headers + core_asset_headers + "\n" + "\n".join(asset_headers),
        encoding="utf-8",
    )
    (output / "robots.txt").write_text("User-agent: *\nDisallow: /api/\n", encoding="utf-8")
    manifest = {"go": subprocess.check_output(["go", "version"], text=True).strip(), "wasm_sha256": hashlib.sha256(wasm.read_bytes()).hexdigest(), "wasm_bytes": wasm.stat().st_size,
                "source_commit": git_commit, "source_modified": bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).strip()),
                "source_sha256": source_hash if not prebuilt else None, "built_at": datetime.now(timezone.utc).isoformat(),
                "target": "js/wasm", "cgo": False, "optimizations": "Go default optimization and inlining; -trimpath; -ldflags=-s -w",
                "prebuilt": bool(prebuilt)}
    if prebuilt:
        provenance = prebuilt.parent.parent / "build-info.json"
        if provenance.is_file():
            previous = json.loads(provenance.read_text(encoding="utf-8"))
            if previous.get("wasm_sha256") == manifest["wasm_sha256"]:
                if previous.get("go") != manifest["go"]:
                    raise ValueError("Prebuilt WASM and installed Go runtime use different toolchains")
                manifest = previous
    manifest["wasm_gzip_bytes"] = len(compressed)
    manifest["gnn_weights_gzip_bytes"] = len(weights_compressed)
    manifest["browser_assets"] = browser_assets
    if ide_dist:
        manifest["ide_sha256"] = hashlib.sha256((output / "ide/index.html").read_bytes()).hexdigest()
    for name, asset in (("gnn_wasm_sha256", rust_wasm), ("gnn_weights_sha256", weights)):
        actual = hashlib.sha256(asset.read_bytes()).hexdigest()
        if prebuilt and manifest.get(name) not in (None, actual):
            raise ValueError(f"Prebuilt {asset.name} does not match its build provenance")
    manifest["gnn_wasm_sha256"] = hashlib.sha256(rust_wasm.read_bytes()).hexdigest()
    manifest["gnn_weights_sha256"] = hashlib.sha256(weights.read_bytes()).hexdigest()
    manifest.setdefault("rust", subprocess.check_output(["rustc", "--version"], text=True).strip())
    manifest.setdefault("gnn_optimizations", "Rust release, LTO, simd128, panic=abort, strip-all")
    asset_digest = hashlib.sha256()
    browser_scripts = [output / url.lstrip("/") for url in browser_assets.values() if url.endswith(".js")]
    ui_scripts = [static / name for name in ("app.js", "site-check.js", "ide-handoff.js", "workspace.js", "workspace-preview.js")]
    for asset in sorted([output / "index.html", build_frame, *browser_scripts, *ui_scripts, *static.glob("*.css")]):
        asset_digest.update(asset.relative_to(output).as_posix().encode() + b"\0" + asset.read_bytes().replace(b"\r\n", b"\n"))
    if ide_dist:
        asset_digest.update(b"ide/index.html\0" + (output / "ide/index.html").read_bytes().replace(b"\r\n", b"\n"))
    manifest["browser_assets_sha256"] = asset_digest.hexdigest()
    manifest["browser_assets_hash_format"] = "UTF-8 text with LF line endings"
    (output / "build-info.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    cloud = ROOT / "web/site-check"
    shutil.copytree(cloud / "functions", output / "netlify/functions", dirs_exist_ok=True)
    for name in ("package.json", "package-lock.json"):
        shutil.copyfile(cloud / name, output / name)
    cloud_digest = hashlib.sha256()
    for source in sorted([*cloud.glob("functions/**/*.mjs"), cloud / "package.json", cloud / "package-lock.json"]):
        cloud_digest.update(source.relative_to(cloud).as_posix().encode() + b"\0" + source.read_bytes().replace(b"\r\n", b"\n"))
    manifest["site_check_functions_sha256"] = cloud_digest.hexdigest()
    (output / "build-info.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (output / ".gitignore").write_text("node_modules/\n.netlify/\n", encoding="utf-8")
    (output / "netlify.toml").write_text('[build]\n  publish = "."\n\n[functions]\n  directory = "netlify/functions"\n  node_bundler = "esbuild"\n  external_node_modules = ["@sparticuz/chromium", "puppeteer-core"]\n', encoding="utf-8")
    (output / "README.md").write_text("""# Mega Analyzer in the browser

Static deployment of the existing `analyzer --web` interface with the Go CLI
compiled to WebAssembly. Netlify serves this repository with `publish = "."`
and no build command. Connect the `main` branch for automatic deployments.

Analysis runs in 1–4 browser workers (default 2) for full/Minecraft scans.
The coordinator owns global analysis; helpers scan individual files. Input
files are never uploaded. Results
remain in tab memory: download them before closing or reloading the page.
The separate /site-check tool sends a public URL to Netlify Functions for
domain RDAP, DNS, TLS, network records and HTTP/HTML resource requests. Cloud view runs
Chromium on Netlify and returns a screenshot and bounded automatic activity.
It uses no user cookies, files, login or form submissions. The browser's
network is fulfilled by a DNS-pinned public-address-only HTTP client.
Maximum input size: 512 MiB. Timeout accepts 0–3600 seconds (default 300);
0 disables it. A dismissible startup dialog can remember “Don't show again”.
Worker count and timeout are remembered in this browser. Device/VM
execution, native subprocesses and network proxy tools require the desktop
application. Native binary inspection uses the Go engine.
The trained GNN runs in a separate Rust WASM module within the coordinator,
using the same weight JSON and classification gates as the desktop analyzer.
Building from source requires Rust with the wasm32-unknown-unknown target.

To update this repository, run `python scripts/build_web_site.py --output
<this-checkout>` in the Mega Analyzer source checkout with the required Go
toolchain installed. Commit the regenerated static files. `build-info.json`
records the compiler version and WASM SHA-256. The Go runtime JavaScript must
always match the compiler that produced `static/analyzer.wasm`.
The browser loads fingerprinted assets listed in `build-info.json`. Serve the
gzip files with their `_headers` MIME types and `Content-Encoding: gzip`.
""", encoding="utf-8")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--wasm", type=Path, help="Already-built WASM from the installed Go toolchain")
    parser.add_argument("--output", type=Path, default=ROOT / "dist/web")
    parser.add_argument("--ide-dist", type=Path, help="Built APK Editor dist directory to publish at /ide/")
    args = parser.parse_args()
    build(args.output.absolute(), args.wasm, args.ide_dist.resolve() if args.ide_dist else None)
