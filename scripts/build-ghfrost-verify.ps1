# Builds the gh-frost browser verifier (the wasm/ crate of gh-frost: its key-less verify-*
# checks) into src/pkg-ghfrost/. gh-frost lives outside this repository: set GHFROST_DIR, or it
# looks for a gh-frost folder next to this repository, then one level above that.
# Without this output the app still builds and the gh-frost cards say the verifier is not built.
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
$GhFrostDir = $env:GHFROST_DIR
if (-not $GhFrostDir) {
  $Parent = Split-Path -Parent $Root
  $GhFrostDir = @((Join-Path $Parent "gh-frost"), (Join-Path (Split-Path -Parent $Parent) "gh-frost")) |
    Where-Object { Test-Path (Join-Path $_ "wasm\Cargo.toml") } | Select-Object -First 1
  if (-not $GhFrostDir) { $GhFrostDir = Join-Path $Parent "gh-frost" }
}
$CrateDir = Join-Path $GhFrostDir "wasm"
$OutDir = Join-Path $Root "src\pkg-ghfrost"
if (-not (Test-Path (Join-Path $CrateDir "Cargo.toml"))) {
  Write-Error "gh-frost wasm crate not found at $CrateDir (set GHFROST_DIR to the gh-frost repository)"
  exit 1
}

$cargoArgs = @("build", "--release", "--manifest-path", (Join-Path $CrateDir "Cargo.toml"), "--target", "wasm32-unknown-unknown")
if ($Toolchain) { $cargoArgs = @("+$Toolchain") + $cargoArgs }
Write-Host ">>> Building gh-frost wasm verifier (wasm32-unknown-unknown, release)..." -ForegroundColor Cyan
$env:CARGO_TARGET_DIR = Join-Path $CrateDir "target"
& cargo @cargoArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# wasm-bindgen-cli must match the crate's pinned wasm-bindgen (0.2.130, see gh-frost wasm/README.md).
$WasmIn = Join-Path $CrateDir "target\wasm32-unknown-unknown\release\gh_frost_wasm.wasm"
if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
New-Item -ItemType Directory -Path $OutDir | Out-Null
wasm-bindgen --target web --out-dir $OutDir $WasmIn
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$WasmOut = Join-Path $OutDir "gh_frost_wasm_bg.wasm"
if (Get-Command wasm-opt -ErrorAction SilentlyContinue) {
  wasm-opt -Oz $WasmOut -o $WasmOut
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
node -e "const fs=require('fs'),z=require('zlib');const b=fs.readFileSync(process.argv[1]);console.log('gh-frost verifier wasm: raw',b.length,'gzip',z.gzipSync(b,{level:9}).length,'brotli',z.brotliCompressSync(b).length)" $WasmOut
