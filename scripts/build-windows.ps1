# Build native Windows x64 artifacts from the pinned local checkout and
# verified upstream crate. No admin, no PATH/policy/firewall/service changes.
[CmdletBinding()]
param(
    [string]$OutputDir,
    [string]$LocalCrate,
    [switch]$Offline,
    [switch]$Metrics,
    [switch]$Install
)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitOperatingSystem) {
    throw 'Native Windows x64 is required; WSL is not native Windows.'
}
if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -and $env:PROCESSOR_ARCHITEW6432 -ne 'AMD64') {
    throw 'Native AMD64/x64 PowerShell is required.'
}
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell.' }
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (-not $OutputDir) { $OutputDir = Join-Path $repo 'dist\windows-x64' }
$OutputDir = [IO.Path]::GetFullPath($OutputDir)
$managerVersion = '0.2.0'
$expectedCrate = 'dce8c3e45b22d565947d8ab0e45f1f83f6febaa721663fd245dc00fa1754b6d0'
$expectedPatch = 'c47f64d67ea2a246d9dbbed07ea219aa79387fd6593d51f000f249701a2a70d1'
$expectedEngine = if ($Metrics) { 'wgproxyrs 0.3.0+trendproxy.metrics.1' } else { 'wgproxyrs 0.3.0' }
. (Join-Path $PSScriptRoot 'windows-build-tools.ps1')
$cargo = Resolve-BuildApplication 'cargo.exe'
$tar = Resolve-BuildApplication 'tar.exe'
$git = Resolve-BuildApplication 'git.exe'
$rustup = Resolve-BuildApplication 'rustup.exe'
$rustVersion = (Invoke-BuildApplication $rustup @('run','1.98.1','rustc','--version') 'Pinned Rust version query failed.' | Out-String).Trim()
if (-not $rustVersion.StartsWith('rustc 1.98.1 ')) {
    throw 'Install pinned Rust 1.98.1 and MSVC x64 Build Tools first; no administrator setup is run here.'
}
$offlineArgs = @()
if ($Offline) {
    if (-not $LocalCrate) { throw '-Offline requires -LocalCrate with the verified source archive and cached Cargo dependencies.' }
    $offlineArgs = @('--offline')
}
$dirty=(Invoke-BuildApplication $git @('-C',$repo,'status','--porcelain') 'Cannot verify clean committed checkout.' | Out-String).Trim()
if ($dirty) { throw 'Build release artifacts from a clean committed checkout.' }
$temp = Join-Path ([IO.Path]::GetTempPath()) ('trendproxy-build-' + [Guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $temp)
$oldTarget = $env:CARGO_TARGET_DIR
function Invoke-Cargo([string]$workingDirectory,[string[]]$CargoArgs) {
    Push-Location $workingDirectory
    try {
        Invoke-BuildApplication $cargo (@('+1.98.1') + $CargoArgs) 'Locked Cargo build failed.'
    } finally { Pop-Location }
}
try {
    $archive = Join-Path $temp 'wgproxyrs-0.3.0.crate'
    if ($LocalCrate) { Copy-Item -LiteralPath (Resolve-Path $LocalCrate).Path -Destination $archive }
    else {
        Invoke-WebRequest -UseBasicParsing -Uri 'https://static.crates.io/crates/wgproxyrs/wgproxyrs-0.3.0.crate' -OutFile $archive
    }
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expectedCrate) {
        throw 'Upstream source checksum mismatch; nothing executed.'
    }
    Invoke-BuildApplication $tar @('-xf',$archive,'-C',$temp) 'Unable to unpack verified crate.'
    $engineSource = Join-Path $temp 'wgproxyrs-0.3.0'
    if ($Metrics) {
        $patch = Join-Path $repo 'packaging\engine-metrics.patch'
        if ((Get-FileHash -LiteralPath $patch -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expectedPatch) { throw 'Metrics patch checksum mismatch.' }
        Push-Location $engineSource
        try {
            Invoke-BuildApplication $git @('apply','--check',$patch) 'Metrics patch does not apply exactly.'
            Invoke-BuildApplication $git @('apply',$patch) 'Metrics patch failed.'
        } finally { Pop-Location }
    }
    $engineTarget = Join-Path $temp 'engine-target'
    $env:CARGO_TARGET_DIR = $engineTarget
    Invoke-Cargo $engineSource (@('build','--locked','--release','--target','x86_64-pc-windows-msvc','--bin','wgproxyrs') + $offlineArgs)
    $managerTarget = Join-Path $temp 'manager-target'
    $env:CARGO_TARGET_DIR = $managerTarget
    Invoke-Cargo $repo (@('build','--locked','--release','--target','x86_64-pc-windows-msvc','--bin','trendproxy') + $offlineArgs)
    $managerExe = Join-Path $managerTarget 'x86_64-pc-windows-msvc\release\trendproxy.exe'
    $engineExe = Join-Path $engineTarget 'x86_64-pc-windows-msvc\release\wgproxyrs.exe'
    $actualManager = (Invoke-BuildApplication $managerExe @('--version') 'Manager version query failed.' | Out-String).Trim()
    if ($actualManager -cne "trendproxy $managerVersion") { throw 'Unexpected manager version.' }
    if ((Invoke-BuildApplication $engineExe @('--version') 'Engine version query failed.' | Out-String).Trim() -cne $expectedEngine) { throw 'Unexpected engine version.' }
    $managerHash = (Get-FileHash -LiteralPath $managerExe -Algorithm SHA256).Hash.ToLowerInvariant()
    $engineHash = (Get-FileHash -LiteralPath $engineExe -Algorithm SHA256).Hash.ToLowerInvariant()
    $release = Join-Path $OutputDir ($managerVersion + '-' + $managerHash + '-' + $engineHash)
    if (Test-Path -LiteralPath $release) { throw "Artifact directory already exists: $release" }
    [void](New-Item -ItemType Directory -Path $release)
    Copy-Item -LiteralPath $managerExe -Destination (Join-Path $release 'trendproxy.exe')
    Copy-Item -LiteralPath $engineExe -Destination (Join-Path $release 'wgproxyrs.exe')
    Copy-Item -LiteralPath (Join-Path $engineSource 'LICENSE') -Destination (Join-Path $release 'wgproxyrs-LICENSE')
    @("$managerHash  trendproxy.exe","$engineHash  wgproxyrs.exe") | Set-Content -Encoding Ascii (Join-Path $release 'SHA256SUMS')
    $gitSha = (Invoke-BuildApplication $git @('-C',$repo,'rev-parse','HEAD') 'Cannot determine manager commit.' | Out-String).Trim()
    [ordered]@{
        source_commit=$gitSha;rust=$rustVersion;target='x86_64-pc-windows-msvc';
        engine=$expectedEngine;engine_source_sha256=$expectedCrate;
        metrics_patch_sha256= $(if ($Metrics) {$expectedPatch} else {$null});
        manager=$actualManager;manager_sha256=$managerHash;engine_sha256=$engineHash;
        native_tunnel_verified=$false
    } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $release 'provenance.json')
    Write-Output "Native build artifacts: $release"
    if ($Install) {
        & (Join-Path $repo 'install.ps1') -ManagerExe (Join-Path $release 'trendproxy.exe') -EngineExe (Join-Path $release 'wgproxyrs.exe') -ManagerSha256 $managerHash -EngineSha256 $engineHash
        if ($LASTEXITCODE -ne 0) { throw 'Installer failed.' }
    }
} finally {
    $env:CARGO_TARGET_DIR=$oldTarget
    Remove-Item -LiteralPath $temp -Recurse -Force
}
