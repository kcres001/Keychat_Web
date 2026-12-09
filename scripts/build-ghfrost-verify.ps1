# Builds the gh-frost browser verifier (gh-frost's key-less verify-* checks as wasm) into
# src/pkg-ghfrost/. The crate lives outside this repository: set GHFROST_VERIFY_DIR, or it
# looks for a gh-frost-verify-wasm folder next to this repository, then one level above that.
# Without this output the app still builds and the
# gh-frost cards say the verifier is not built.
param(
  # Rust toolchain that has wasm32-unknown-unknown installed, e.g. 1.94.1 (empty: the default).
  [string]$Toolchain = $env:GHFROST_RUST_TOOLCHAIN
)
$ErrorActionPreference = "Stop"
# wasm-opt (binaryen) is optional; WASM_OPT_DIR as in build-wasm.ps1.
if ($env:WASM_OPT_DIR -and (Test-Path $env:WASM_OPT_DIR) -and ($env:PATH -notlike "*$($env:WASM_OPT_DIR)*")) {
  $env:PATH = "$($env:WASM_OPT_DIR);$env:PATH"
}

$Root = Split-Path -Parent $PSScriptRoot
$CrateDir = $env:GHFROST_VERIFY_DIR
if (-not $CrateDir) {
  $Parent = Split-Path -Parent $Root
  $CrateDir = @((Join-Path $Parent "gh-frost-verify-wasm"), (Join-Path (Split-Path -Parent $Parent) "gh-frost-verify-wasm")) |
    Where-Object { Test-Path (Join-Path $_ "Cargo.toml") } | Select-Object -First 1
  if (-not $CrateDir) { $CrateDir = Join-Path $Parent "gh-frost-verify-wasm" }
}
$OutDir = Join-Path $Root "src\pkg-ghfrost"
if (-not (Test-Path (Join-Path $CrateDir "Cargo.toml"))) {
  Write-Error "gh-frost-verify-wasm not found at $CrateDir (set GHFROST_VERIFY_DIR)"
  exit 1
}

$cargoArgs = @("build", "--release", "--lib", "--target", "wasm32-unknown-unknown")
if ($Toolchain) { $cargoArgs = @("+$Toolchain") + $cargoArgs }
Write-Host ">>> Building gh-frost-verify-wasm (wasm32-unknown-unknown, release)..." -ForegroundColor Cyan
Push-Location $CrateDir
try {
  $env:CARGO_TARGET_DIR = Join-Path $CrateDir "target"
  & cargo @cargoArgs
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
  Pop-Location
}

$WasmIn = Join-Path $CrateDir "target\wasm32-unknown-unknown\release\ghfrost_verify_wasm.wasm"
if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
New-Item -ItemType Directory -Path $OutDir | Out-Null
wasm-bindgen --target web --out-dir $OutDir $WasmIn
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$WasmOut = Join-Path $OutDir "ghfrost_verify_wasm_bg.wasm"
if (Get-Command wasm-opt -ErrorAction SilentlyContinue) {
  wasm-opt -Oz $WasmOut -o $WasmOut
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
node -e "const fs=require('fs'),z=require('zlib');const b=fs.readFileSync(process.argv[1]);console.log('gh-frost verifier wasm: raw',b.length,'gzip',z.gzipSync(b,{level:9}).length,'brotli',z.brotliCompressSync(b).length)" $WasmOut
