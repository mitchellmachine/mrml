[CmdletBinding()]
param(
    [switch] $ReuseDeclaredDriver,
    [string] $ExpectedDriverSha256
)

$ErrorActionPreference = "Stop"

$root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\..\.."))
$frontend = Join-Path $root "target\debug\mrml.exe"
$source = Join-Path $root "docs\compiler\probes\frontend_compile_pe.rs"
$run = Join-Path $root "target\compiler-profile-pe\run-$PID"
$object = Join-Path $run "frontend_compile_pe.obj"
$executable = Join-Path $run "frontend_compile_pe.exe"
$inspection = Join-Path $run "inspection.json"
$inspectionError = Join-Path $run "inspection.stderr"
$receipt = Join-Path $run "receipt.txt"

if (-not (Test-Path -LiteralPath $frontend -PathType Leaf)) {
    throw "build target/debug/mrml.exe with the pinned Oracle before running this probe"
}
if (Test-Path -LiteralPath $run) {
    throw "refusing to reuse artifact-profile output $run"
}
New-Item -ItemType Directory -Path $run | Out-Null

if (-not $ReuseDeclaredDriver) {
    & $frontend build mrml-rustc-driver --release
    if ($LASTEXITCODE -ne 0) {
        throw "declared compiler-driver build failed with exit $LASTEXITCODE"
    }
}
$driver = Join-Path $root "target\mrml-native\windows\release\mrml-rustc.exe"
if (-not (Test-Path -LiteralPath $driver -PathType Leaf)) {
    throw "declared compiler-driver output is missing"
}
$driverSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $driver).Hash.ToLowerInvariant()
if ($ReuseDeclaredDriver) {
    if (-not $ExpectedDriverSha256) {
        throw "reusing the declared driver requires -ExpectedDriverSha256"
    }
    if ($driverSha256 -ne $ExpectedDriverSha256.ToLowerInvariant()) {
        throw "declared compiler-driver identity does not match -ExpectedDriverSha256"
    }
}

& $driver --inspect-source-json $source --target-os windows --features `
    1> $inspection 2> $inspectionError
if ($LASTEXITCODE -ne 0) {
    throw "source inspection failed with exit $LASTEXITCODE"
}
if ((Get-Item -LiteralPath $inspectionError).Length -ne 0) {
    throw "successful source inspection wrote to standard error"
}
$inspectionRecord = Get-Content -Raw -LiteralPath $inspection | ConvertFrom-Json
if ($inspectionRecord.path -ne $source -or
    $inspectionRecord.active_items -ne 1 -or
    $inspectionRecord.status -ne "ok") {
    throw "source inspection record did not describe the exact valid fixture"
}

& $driver --emit coff --function start $source -o $object --target-os windows
if ($LASTEXITCODE -ne 0) {
    throw "experimental COFF emission failed with exit $LASTEXITCODE"
}

& $driver --link-coff $object --entry start -o $executable
if ($LASTEXITCODE -ne 0) {
    throw "experimental PE link failed with exit $LASTEXITCODE"
}

& $executable
$executionStatus = $LASTEXITCODE
if ($executionStatus -ne 42) {
    throw "experimental PE output returned $executionStatus instead of 42"
}

$objectItem = Get-Item -LiteralPath $object
$executableItem = Get-Item -LiteralPath $executable
$objectSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $object).Hash.ToLowerInvariant()
$executableSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $executable).Hash.ToLowerInvariant()
$sourceSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $source).Hash.ToLowerInvariant()
@(
    "profile=mrml-rustc-experimental"
    "target=windows"
    "inspection=PASS"
    "emit=PASS"
    "link=PASS"
    "run_exit=$executionStatus"
    "source_sha256=$sourceSha256"
    "driver_sha256=$driverSha256"
    "object_bytes=$($objectItem.Length)"
    "object_sha256=$objectSha256"
    "executable_bytes=$($executableItem.Length)"
    "executable_sha256=$executableSha256"
) | Set-Content -LiteralPath $receipt -Encoding utf8NoBOM

Get-Content -LiteralPath $receipt
