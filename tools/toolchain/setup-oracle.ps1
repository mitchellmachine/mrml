[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\.."))

# The standalone bundle already includes its matching GNU LLVM toolchain.
if ($env:MRML_ORACLE6_ROOT) {
    $Prefix = $env:MRML_ORACLE6_ROOT
    if (-not [IO.Path]::IsPathFullyQualified($Prefix)) { throw "Oracle 6 prefix must be absolute" }
    $Bin = Join-Path $Prefix "bin"
    $Mingw = Join-Path $Prefix "llvm-mingw\bin"
    $Rustc = Join-Path $Bin "rustc.exe"
    $Linker = Join-Path $Mingw "x86_64-w64-mingw32-clang.exe"
    if (-not (Test-Path -LiteralPath (Join-Path $Bin "cargo.exe") -PathType Leaf) -or
        -not (Test-Path -LiteralPath $Linker -PathType Leaf)) {
        throw "Oracle 6 requires its bundled Cargo and LLVM-MinGW"
    }
    # The compiler loads runtime DLLs from the bundled LLVM-MinGW directory.
    $PreviousPath = $env:PATH
    try {
        $env:PATH = "$Bin;$Mingw;$PreviousPath"
        $Version = & $Rustc -Vv
        $VersionExitCode = $LASTEXITCODE
    } finally {
        $env:PATH = $PreviousPath
    }
    if ($VersionExitCode -ne 0 -or
        $Version -cnotcontains "commit-hash: 725c06fe9f32c87125361fadd06faa19be82ee0a" -or
        $Version -cnotcontains "host: x86_64-pc-windows-gnullvm") {
        throw "Wrong Oracle 6 compiler identity"
    }
    $env:PATH = "$Bin;$Mingw;$env:PATH"
    if ($env:GITHUB_PATH) { $Bin, $Mingw >> $env:GITHUB_PATH }
    # The Clang driver supplies import libraries from this bundle to LLD.
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER = $Linker
    if ($env:GITHUB_ENV) {
        "MRML_ORACLE6_ROOT=$Prefix" >> $env:GITHUB_ENV
        "CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER=$Linker" >> $env:GITHUB_ENV
    }
    Write-Host "MRML standalone Oracle 6 ready"
    return
}

if ($env:GITHUB_ACTIONS -eq "true") {
    throw "GitHub Actions requires a verified Oracle 6 installation prefix"
}

$ToolchainFile = Join-Path $RepoRoot "rust-toolchain.toml"
$ToolchainText = Get-Content -Raw -LiteralPath $ToolchainFile

$ChannelMatch = [regex]::Match($ToolchainText, '(?m)^\s*channel\s*=\s*"([^"]+)"\s*$')
if (-not $ChannelMatch.Success) { throw "Could not read the pinned channel from rust-toolchain.toml" }
$Channel = $ChannelMatch.Groups[1].Value
$WindowsToolchain = "$Channel-x86_64-pc-windows-gnullvm"

function Get-TomlArray([string]$Name) {
    $Match = [regex]::Match($ToolchainText, "(?m)^\s*$Name\s*=\s*\[([^\]]*)\]\s*$")
    if (-not $Match.Success) { return @() }
    return @([regex]::Matches($Match.Groups[1].Value, '"([^"]+)"') | ForEach-Object { $_.Groups[1].Value })
}

if (-not (Get-Command rustup -ErrorAction SilentlyContinue)) { throw "rustup is required" }
# rustup can otherwise auto-install the checkout's implicit Windows host
# toolchain (often MSVC) before we select gnullvm explicitly.
Push-Location -LiteralPath ([IO.Path]::GetTempPath())
try {
    $Installed = @(rustup toolchain list)
    if ($LASTEXITCODE -ne 0) { throw "rustup toolchain list failed" }
} finally {
    Pop-Location
}
if (-not ($Installed | Where-Object { $_ -match "^$([regex]::Escape($WindowsToolchain))(\s|$)" })) {
    rustup toolchain install $WindowsToolchain --profile minimal --component rust-mingw
}

$InstalledComponents = @(rustup component list --toolchain $WindowsToolchain --installed)
foreach ($Component in (Get-TomlArray "components")) {
    if (-not ($InstalledComponents | Where-Object { $_ -match "^$([regex]::Escape($Component))(-|$)" })) {
        rustup component add --toolchain $WindowsToolchain $Component
    }
}
if (-not ($InstalledComponents | Where-Object { $_ -match '^rust-mingw(-|$)' })) {
    rustup component add --toolchain $WindowsToolchain rust-mingw
}
$InstalledTargets = @(rustup target list --toolchain $WindowsToolchain --installed)
foreach ($Target in (Get-TomlArray "targets")) {
    if ($InstalledTargets -notcontains $Target) {
        rustup target add --toolchain $WindowsToolchain $Target
    }
}

$OracleFile = Get-Item -LiteralPath (Join-Path $RepoRoot "docs\compiler\oracles\ORACLE-0004.md")
$OracleText = Get-Content -Raw -LiteralPath $OracleFile.FullName
$CommitMatch = [regex]::Match($OracleText, '(?m)^- full commit: `([0-9a-f]{40})`\r?$')
if (-not $CommitMatch.Success) { throw "Could not read the full commit from $($OracleFile.Name)" }
$ExpectedCommit = $CommitMatch.Groups[1].Value
$ActualCommitLine = rustup run $WindowsToolchain rustc -Vv | Where-Object { $_ -like "commit-hash:*" }
$ActualCommit = ($ActualCommitLine -replace '^commit-hash:\s*', '').Trim()
if ($ActualCommit -ne $ExpectedCommit) {
    throw "rustc commit $ActualCommit does not match $($OracleFile.Name) ($ExpectedCommit)"
}

$env:RUSTUP_TOOLCHAIN = $WindowsToolchain
$CargoBin = Join-Path $HOME ".cargo\bin"
if (($env:PATH -split ';') -notcontains $CargoBin) { $env:PATH = "$CargoBin;$env:PATH" }

Write-Host "MRML Windows oracle ready: $WindowsToolchain ($ActualCommit)"
Write-Host "Dot-source this script (`. .\tools\toolchain\setup-oracle.ps1`) to retain the environment in the current PowerShell session."
