<#
.SYNOPSIS
Build the Windows Mega-Analyzer binary with native GNN support enabled.

.EXAMPLE
    .\build.ps1
    .\build.ps1 -Version 1.0.0-beta.1
#>
[CmdletBinding()]
param(
    [string]$Version = $(Get-Content (Join-Path $PSScriptRoot 'VERSION') -Raw).Trim()
)

$ErrorActionPreference = "Stop"
$projectRoot = $PSScriptRoot
$outputDir = Join-Path $projectRoot "bin"
$rustManifest = Join-Path $projectRoot "rust\Cargo.toml"
$gnnDLL = Join-Path $projectRoot "rust\target\release\omnisec_ml_gnn.dll"
$analyzerEXE = Join-Path $outputDir "analyzer.exe"
$stagedAnalyzerEXE = Join-Path $outputDir "analyzer.build.exe"
$stagedDecompilerEXE = Join-Path $outputDir "decompiler.build.exe"
$buildDate = Get-Date -Format "yyyy-MM-dd"
$buildCommit = (& git -C $projectRoot rev-parse HEAD).Trim()

foreach ($tool in "cargo", "go", "zig") {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "Required tool '$tool' was not found in PATH."
    }
}

New-Item -ItemType Directory -Force -Path $outputDir | Out-Null

Push-Location $projectRoot
try {
    Write-Host "[1/3] Building Rust GNN library..." -ForegroundColor Cyan
    & cargo build --manifest-path $rustManifest --release -p omnisec-ml-gnn
    if ($LASTEXITCODE -ne 0) { throw "Rust GNN build failed (exit $LASTEXITCODE)." }

    if (-not (Test-Path -LiteralPath $gnnDLL)) {
        throw "GNN DLL was not produced: $gnnDLL"
    }

    # Go's cgo flag validation rejects any archive that contains an .llvmbc
    # (LLVM LTO bitcode) section inside a #cgo -L directory — not only the
    # archive the -l flag resolves to, but every *.lib sitting next to it.
    # Cargo's staticlib outputs embed bitcode under `lto = "thin"`, so drop
    # every non-import archive before linking (the *.dll.lib import stubs the
    # linker actually consumes carry no bitcode and stay untouched).
    Write-Host "[1b/3] Dropping LTO bitcode archives from cgo -L paths..." -ForegroundColor Cyan
    foreach ($libDir in (Join-Path $projectRoot "rust\target\release"), (Join-Path $projectRoot "rust\target\release\deps")) {
        Get-ChildItem -LiteralPath $libDir -Filter *.lib -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notlike '*.dll.lib' } |
            ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
    }

    Write-Host "[2/3] Building analyzer.exe with GNN support..." -ForegroundColor Cyan
    $previousCGO = $env:CGO_ENABLED
    $previousCC = $env:CC
    try {
        $env:CGO_ENABLED = "1"
        $env:CC = "zig cc"
        $linkFlags = "-s -w -X main.Version=$Version -X main.BuildDate=$buildDate -X main.CommitHash=$buildCommit"
        & go build "-tags=omnisec_ml_gnn" -trimpath "-ldflags=$linkFlags" -o $stagedAnalyzerEXE ./pkg/cmd/analyzer
        if ($LASTEXITCODE -ne 0) { throw "Analyzer build failed (exit $LASTEXITCODE)." }
    } finally {
        $env:CGO_ENABLED = $previousCGO
        $env:CC = $previousCC
    }

    Write-Host "[4/4] Building standalone decompiler.exe (no Java/SDK)..." -ForegroundColor Cyan
    $decompilerEXE = Join-Path $outputDir "decompiler.exe"
    & go build -trimpath "-ldflags=-s -w -X mega-analyzer/pkg/buildinfo.Version=$Version -X mega-analyzer/pkg/buildinfo.BuildDate=$buildDate -X mega-analyzer/pkg/buildinfo.CommitHash=$buildCommit" -o $stagedDecompilerEXE ./cmd/decompiler
    if ($LASTEXITCODE -ne 0) { throw "Decompiler build failed (exit $LASTEXITCODE)." }

    # Publish only after both native builds have succeeded. A running scanner
    # keeps its executable locked; fail without stopping the user's process.
    foreach ($destination in @($analyzerEXE, $decompilerEXE, (Join-Path $projectRoot "analyzer.exe"))) {
        if (Test-Path -LiteralPath $destination) {
            $handle = [System.IO.File]::Open($destination, 'Open', 'ReadWrite', 'None')
            $handle.Dispose()
        }
    }
    & go version -m $stagedAnalyzerEXE
    if ($LASTEXITCODE -ne 0) { throw "Staged analyzer verification failed." }
    Write-Host "[4/4] Publishing checked binaries and GNN runtime..." -ForegroundColor Cyan
    Copy-Item -LiteralPath $gnnDLL -Destination $outputDir -Force
    Move-Item -LiteralPath $stagedAnalyzerEXE -Destination $analyzerEXE -Force
    Move-Item -LiteralPath $stagedDecompilerEXE -Destination $decompilerEXE -Force
    if (Test-Path -LiteralPath (Join-Path $projectRoot "analyzer.exe")) {
        Copy-Item -LiteralPath $analyzerEXE -Destination (Join-Path $projectRoot "analyzer.exe") -Force
    }

} finally {
    Pop-Location
}

Write-Host "Done: $analyzerEXE" -ForegroundColor Green
Write-Host "Run:  .\bin\analyzer.exe -t .\app.apk -gnn-model .\rust\gnn_weights.json" -ForegroundColor Green
