#!/usr/bin/env python3
"""Ensure fixture exceptions still detect new credentials in the same paths."""
import argparse
import base64
import json
from pathlib import Path
import random
import shutil
import string
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def verify(executable):
    executable = shutil.which(str(executable)) or str(Path(executable).resolve())
    # These are synthetic controls. A fixed sequence keeps detector decisions
    # reproducible while exercising a different value in each path.
    rng = random.Random(0)
    with tempfile.TemporaryDirectory(prefix="gitleaks-policy-") as directory:
        root = Path(directory)
        fixture = "demo/vulnerable-app/assets/config.properties"
        names = [
            "docs/example.md", "README.md", "pkg/internal/secrets/generic_test.go", fixture,
            "pkg/internal/apkloader/metadata_assets_test.go",
            "pkg/internal/apkloader/native_elf_recovery_test.go",
            "pkg/internal/fpfilter/pem_regression_test.go",
            "pkg/internal/pipeline/apk_signing_findings.go",
            "pkg/internal/pipeline/asset_decryptor_test.go",
            "pkg/internal/pipeline/metadata_asset_recovery_test.go",
            "pkg/internal/sastrules/secrets_crypto_test.go",
            "scripts/test_keygen_wasm.cjs",
        ]
        original_fixture = (ROOT / fixture).read_text(encoding="utf-8")
        for name in names:
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            # Sample without replacement so detector entropy thresholds cannot
            # make this positive control fail randomly.
            token = "ghp_" + "".join(rng.sample(string.ascii_letters + string.digits, 36))
            generic = "".join(rng.sample(string.ascii_letters + string.digits, 40))
            # Synthetic bytes exercise the PEM detector without generating a key.
            marker = "-" * 5
            pem = f"{marker}BEGIN PRIVATE KEY{marker}\n" + base64.b64encode(rng.randbytes(96)).decode() + f"\n{marker}END PRIVATE KEY{marker}\n"
            prefix = original_fixture.rstrip() + "\n" if name == fixture else ""
            target.write_text(prefix + 'token = "' + token + '"\napi_key = "' + generic + '"\n' + pem, encoding="utf-8")
        report = root.parent / (root.name + ".json")
        try:
            result = subprocess.run([str(executable), "dir", "--no-banner", "--redact", "--config", str(ROOT / ".gitleaks.toml"), "--report-format", "json", "--report-path", str(report), "."], cwd=root, capture_output=True, text=True)
            if result.returncode != 1:
                raise AssertionError("Expected new credentials to fail the scan: " + result.stderr)
            findings = json.loads(report.read_text())
            found = {(Path(row["File"]).as_posix(), row["RuleID"]) for row in findings}
            for row in findings:
                if Path(row["File"]).as_posix() == fixture and row["StartLine"] <= len(original_fixture.rstrip().splitlines()):
                    raise AssertionError("Reviewed fixture exception stopped matching; scan from the source root")
            for name in names:
                for rule in ("github-pat", "generic-api-key", "private-key"):
                    if not any((path == name or path.endswith("/" + name)) and detected == rule for path, detected in found):
                        raise AssertionError("Policy skipped a new " + rule + " in " + name + "; scanned matches: " + repr(sorted(found)) + "; " + result.stderr)
        finally:
            report.unlink(missing_ok=True)
    print("New GitHub tokens, generic API keys and PEM blocks detected in all 12 policy control paths")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gitleaks", default="gitleaks")
    verify(parser.parse_args().gitleaks)
