$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$CrateDir = Join-Path $Root "rust\w0-probe"
$OutDir = Join-Path $Root "src\pkg"

# Optional tool directories: set WASM_CLANG_DIR (clang that targets wasm32, e.g. wasi-sdk\bin) and
# WASM_OPT_DIR (wasm-opt) when they are not already on PATH.
$ClangDirs = @(
    $env:WASM_CLANG_DIR,
    $env:WASM_OPT_DIR,
    "C:\Program Files\LLVM\bin"
)
foreach ($d in $ClangDirs) {
    if ($d -and (Test-Path $d) -and ($env:PATH -notlike "*$d*")) {
        $env:PATH = "$d;$env:PATH"
    }
}

# Keep local paths out of the binary: panic messages carry the path of the source file.
$CargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE ".cargo" }
$env:RUSTFLAGS = '--cfg getrandom_backend="wasm_js"' +
    " --remap-path-prefix=$CargoHome=/cargo --remap-path-prefix=$Root=/src"

Write-Host ">>> Building w0-probe (wasm32-unknown-unknown, release)..." -ForegroundColor Cyan
Push-Location $CrateDir
try {
    cargo build --release --target wasm32-unknown-unknown
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $WasmIn = Join-Path $CrateDir "target\wasm32-unknown-unknown\release\w0_probe.wasm"
    if (-not (Test-Path $WasmIn)) {
        Write-Error "Wasm artifact not found: $WasmIn"
        exit 1
    }

    if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
    New-Item -ItemType Directory -Path $OutDir | Out-Null

    Write-Host ">>> Running wasm-bindgen (--target web)..." -ForegroundColor Cyan
    wasm-bindgen --target web --out-dir $OutDir $WasmIn
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $WasmOut = Join-Path $OutDir "w0_probe_bg.wasm"
    if (Get-Command wasm-opt -ErrorAction SilentlyContinue) {
        Write-Host ">>> Running wasm-opt -Oz..." -ForegroundColor Cyan
        wasm-opt -Oz $WasmOut -o $WasmOut
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } else {
        Write-Host ">>> wasm-opt not found, skipping size optimisation" -ForegroundColor Yellow
    }

    # Size report (raw + gzip + brotli via Node zlib)
    node -e "
      const fs = require('fs');
      const zlib = require('zlib');
      const buf = fs.readFileSync(process.argv[1]);
      const gz = zlib.gzipSync(buf, { level: 9 });
      const br = zlib.brotliCompressSync(buf);
      const mb = n => (n / 1048576).toFixed(2) + ' MB';
      console.log('=== W0-4 Wasm Size Report ===');
      console.log('raw   :', buf.length, 'bytes (' + mb(buf.length) + ')');
      console.log('gzip  :', gz.length, 'bytes (' + mb(gz.length) + ')');
      console.log('brotli:', br.length, 'bytes (' + mb(br.length) + ')');
    " $WasmOut
} finally {
    Pop-Location
}
