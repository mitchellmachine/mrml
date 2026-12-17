param(
    [Parameter(Mandatory)][string]$OracleRoot,
    [Parameter(Mandatory)][string]$Dependencies,
    [Parameter(Mandatory)][string]$StorageArchive,
    [Parameter(Mandatory)][string]$Output,
    [switch]$Uefi
)
$ErrorActionPreference = 'Stop'
$rust = Join-Path $OracleRoot 'bin/rustc.exe'
$env:PATH = "$(Join-Path $OracleRoot 'bin');$(Join-Path $OracleRoot 'llvm-mingw/bin');$env:PATH"
$version = & $rust -vV
if ($LASTEXITCODE -or $version -cnotcontains 'commit-hash: 725c06fe9f32c87125361fadd06faa19be82ee0a') {
    throw 'Expected Oracle 6 r2'
}
$version
$fixture = Join-Path $PSScriptRoot 'gigafs_linux_cow_probe.rs'
$codec = Join-Path $PSScriptRoot 'gigafs_pe_cow_result.rs'
$lines = [IO.File]::ReadAllLines($fixture)
$wrapper = @($lines | Where-Object { $_ -cmatch '^fn main\(' })
if ($wrapper.Count -ne 1 -or $wrapper[0] -cnotmatch '^fn main\(\) \{ exercise_guest_local_cow\(\); println!\(') {
    throw 'Review the published fixture wrapper before regenerating the exercise'
}
New-Item -ItemType Directory -Path $Output | Out-Null
$exercise = Join-Path $Output 'cow_exercise.rs'
$source = @('#![no_std]') + @($lines | Where-Object { $_ -cne $wrapper[0] })
[IO.File]::WriteAllText($exercise, ($source -join "`n") + "`n")
if ((Get-FileHash $exercise).Hash -ne '309E5518F1DA44ED4FD19273DA2598803BA07FFD709CF05609F5EC0F6C936D36') {
    throw 'Exercise body differs from the reviewed fixture'
}
$cryptoName = if ($Uefi) { 'libmrml_crypto.rlib' } else { 'libmrml_crypto__core.rlib' }
$crypto = Join-Path $Dependencies $cryptoName
$expectedStorage = if ($Uefi) {
    '77EF3EDC33C7EA8FEC03666FAE6F9C80C2F215DF1BC843A5407037F910A5FEB4'
} else {
    '259FCDE07DFC0BF5B309BD61C5E63F9DED9C37CC6CA3DA45CDF3166DC33B59C4'
}
if ((Get-FileHash $StorageArchive).Hash -ne $expectedStorage) {
    throw 'Storage provider archive differs from the reviewed input'
}
if ((Get-FileHash $crypto).Hash -ne $(if ($Uefi) { '8567C84B6DA87A0B5D0EE5E82B40A3F14747BCB08C0D58B39541B056E0F23BBE' } else { '1FDDE8CC761A0710485F23907809DD735AE68E16E508D56B9909111E49926AEE' })) {
    throw 'Crypto archive differs from the reviewed input'
}
Get-FileHash $rust, $fixture, $exercise, $codec, $StorageArchive, $crypto
$storageDirectory = Split-Path -Parent (Resolve-Path $StorageArchive).Path
$flags = @('--edition', '2024', '-D', 'warnings', '-C', 'panic=abort',
    '-L', "dependency=$Dependencies", '-L', "dependency=$storageDirectory")
if ($Uefi) { $flags += @('--target', 'x86_64-unknown-uefi') }
$library = Join-Path $Output 'libcow_exercise.rlib'
& $rust @flags --crate-type rlib --extern "mrml_storage=$StorageArchive" --extern "mrml_crypto=$crypto" $exercise -o $library
if ($LASTEXITCODE) { throw 'Exercise build failed' }
if ($Uefi) {
    $artifact = Join-Path $Output 'entry.obj'
    & $rust @flags --crate-type lib --emit obj --cfg 'feature="cow-probe-entry"' --extern "cow_exercise=$library" $codec -o $artifact
    if ($LASTEXITCODE) { throw 'COFF object build failed' }
} else {
    $linker = Join-Path $OracleRoot 'llvm-mingw/bin/x86_64-w64-mingw32-clang.exe'
    $env:PATH = "$(Split-Path -Parent $linker);$env:PATH"
    $artifact = Join-Path $Output 'result-test.exe'
    & $rust @flags --test -Zpanic-abort-tests -C "linker=$linker" -C 'link-arg=-Wl,--stack,67108864' --extern "cow_exercise=$library" $codec -o $artifact
    if ($LASTEXITCODE) { throw 'Hosted harness build failed' }
    & (Resolve-Path $artifact).Path
    if ($LASTEXITCODE) { throw 'Hosted harness failed' }
}
Get-FileHash $library, $artifact
