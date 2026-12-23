#Requires -Version 5.1
<#
Native Windows x64 installer smoke. Uses isolated, synthetic x64 console
executables, not engine/daemon or live VPN evidence. No execution-policy,
PATH, scheduled task, service, firewall or route modifications.
Run from a normally authorized PowerShell: .\scripts\test-install-windows.ps1
#>
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

function Assert-That([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}
function Expect-Rejection([scriptblock]$Step, [string]$Diagnostic) {
    $rejected = $false
    try { & $Step | Out-Null } catch {
        if ($_.Exception.Message -notlike "*$Diagnostic*") { throw }
        $rejected = $true
    }
    Assert-That $rejected "Expected refusal: $Diagnostic"
}
function Build-Fixture([string]$Destination, [string]$Version, [string]$Tag, [string]$Architecture = 'x64') {
    $source = "$Destination.cs"
    @"
using System;
static class Fixture {
    static int Main(string[] args) {
        int index = Array.IndexOf(args, "--echo");
        if (index >= 0 && index + 1 < args.Length) {
            Console.WriteLine(args[index + 1]);
            return 0;
        }
        if (Array.IndexOf(args, "--version") >= 0) {
            Console.WriteLine("$Version");
            return 0;
        }
        if (Array.IndexOf(args, "--hold") >= 0) { System.Threading.Thread.Sleep(30000); return 0; }
        Console.WriteLine("$Tag");
        return 0;
    }
}
"@ | Set-Content -LiteralPath $source -Encoding ASCII
    & $compiler /nologo /target:exe "/platform:$Architecture" "/out:$Destination" $source
    if ($LASTEXITCODE -ne 0) { throw "Cannot build synthetic Windows PE fixture ($LASTEXITCODE)." }
}

if ($env:OS -ne 'Windows_NT' -or -not [System.Environment]::Is64BitOperatingSystem) {
    throw 'Native test requires Windows x64. Not run on this machine.'
}
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not [IO.File]::Exists($compiler)) { throw 'Windows .NET Framework C# compiler required for synthetic fixtures.' }
$installer = Join-Path (Split-Path -Parent $PSScriptRoot) 'install.ps1'
$nonce = [Guid]::NewGuid().ToString('N')
$name = "TrendProxy-Test-$nonce"
$unmanagedName = "TrendProxy-Other-$nonce"
$programs = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)) 'Programs'
$root = Join-Path $programs $name
$unmanaged = Join-Path $programs $unmanagedName
$temp = Join-Path ([IO.Path]::GetTempPath()) "TrendProxy fixtures $nonce"
if ([IO.Directory]::Exists($temp) -or [IO.Directory]::Exists($root) -or [IO.Directory]::Exists($unmanaged)) {
    throw 'Unexpected fixture path collision; refusing to run.'
}
[IO.Directory]::CreateDirectory($temp) | Out-Null
try {
    $a = Join-Path $temp 'manager A.exe'
    $b = Join-Path $temp 'manager B.exe'
    $engine = Join-Path $temp 'engine.exe'
    $metricsEngine = Join-Path $temp 'engine metrics.exe'
    $x86 = Join-Path $temp 'wrong x86.exe'
    $wrongVersion = Join-Path $temp 'wrong version.exe'
    $legacy = Join-Path $temp 'legacy manager.exe'
    Build-Fixture $a 'trendproxy 0.2.0' 'artifact A'
    Build-Fixture $b 'trendproxy 0.2.0' 'artifact B'
    Build-Fixture $legacy 'trendproxy 0.1.0' 'previous verified artifact'
    Build-Fixture $engine 'wgproxyrs 0.3.0' 'engine fixture'
    Build-Fixture $metricsEngine 'wgproxyrs 0.3.0+trendproxy.metrics.1' 'engine metrics fixture'
    Build-Fixture $x86 'trendproxy 0.2.0' 'not x64' x86
    Build-Fixture $wrongVersion 'wgproxyrs 0.3.0+trendproxy.metrics.2' 'wrong engine pin'
    $engineHash = (Get-FileHash -LiteralPath $engine -Algorithm SHA256).Hash

    function Install-Fixture([string]$Manager, [string]$Hash = '', [string]$Dest = $name, [string]$Engine = $engine) {
        if (-not $Hash) { $Hash = (Get-FileHash -LiteralPath $Manager -Algorithm SHA256).Hash }
        $eh = (Get-FileHash -LiteralPath $Engine -Algorithm SHA256).Hash
        & $installer -InstallName $Dest -ManagerExe $Manager -EngineExe $Engine `
            -ManagerSha256 $Hash -EngineSha256 $eh | ConvertFrom-Json
    }
    function Get-ActiveId {
        ([IO.File]::ReadAllText((Join-Path $root 'activation.json')) | ConvertFrom-Json).current.id
    }

    Expect-Rejection { Install-Fixture $a ('0' * 64) } 'SHA256'
    Expect-Rejection { Install-Fixture $x86 } 'PE32+'
    Assert-That (-not [IO.Directory]::Exists($root)) 'Invalid digest/architecture created install root.'

    $first = Install-Fixture $a
    $loader = Join-Path $root 'trendproxy.ps1'
    Assert-That ($first.status -eq 'installed') 'First install receipt did not confirm.'
    Assert-That ((& $loader --version) -eq 'trendproxy 0.2.0') 'Installed launcher version.'
    Assert-That ($LASTEXITCODE -eq 0) 'Launcher did not preserve success.'
    Assert-That ((& $loader --echo 'literal with spaces') -eq 'literal with spaces') 'Launcher lost argument boundaries.'
    $doctor = & $installer -Mode Doctor -InstallName $name | ConvertFrom-Json
    Assert-That ($doctor.engineVersion -eq 'wgproxyrs 0.3.0') 'Doctor engine version.'
    Assert-That (-not $doctor.nativeRuntimeVerified) 'PE/version checks are not native runtime acceptance.'
    $acl = Get-Acl -LiteralPath $root
    Assert-That $acl.AreAccessRulesProtected 'Managed installer root ACL must be protected.'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $expectedOwner = $identity.User.Value } finally { $identity.Dispose() }
    foreach ($node in @($root, (Join-Path $root 'releases'), (Join-Path $root 'install.lock'),
        (Join-Path $root 'activation.json'), (Join-Path $root '.trendproxy-install-v1'), $loader,
        (Split-Path -Parent $first.engineExe), $first.managerExe, $first.engineExe)) {
        $owner = (Get-Acl -LiteralPath $node).GetOwner([Security.Principal.SecurityIdentifier]).Value
        Assert-That ($owner -eq $expectedOwner) 'Managed installer object owner must equal TokenUser.'
    }

    # Build the old activation schema and exact digest identity that a v0.1
    # install would have published. Only synthetic PE fixtures are involved.
    $activation = Join-Path $root 'activation.json'
    $freshRecord = ([IO.File]::ReadAllText($activation) | ConvertFrom-Json).current
    $legacyManagerHash = (Get-FileHash -LiteralPath $legacy -Algorithm SHA256).Hash.ToLowerInvariant()
    $legacyEngineHash = $engineHash.ToLowerInvariant()
    $hasher = [Security.Cryptography.SHA256]::Create()
    try {
        $digestBytes = [Text.Encoding]::ASCII.GetBytes("$legacyManagerHash/$legacyEngineHash")
        $legacyId = [BitConverter]::ToString($hasher.ComputeHash($digestBytes)).Replace('-', '').ToLowerInvariant()
    } finally { $hasher.Dispose() }
    $legacyDir = Join-Path (Join-Path $root 'releases') $legacyId
    [IO.Directory]::CreateDirectory($legacyDir) | Out-Null
    $legacyManager = Join-Path $legacyDir 'trendproxy.exe'
    [IO.File]::Copy($legacy, $legacyManager)
    [IO.File]::Copy($engine, (Join-Path $legacyDir 'wgproxyrs.exe'))
    # Reproduce v0.1 verified private owner invariant, even if the
    # runner's default TokenOwner is not TokenUser.
    $ownerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    foreach ($node in @($legacyDir, $legacyManager, (Join-Path $legacyDir 'wgproxyrs.exe'))) {
        $acl = Get-Acl -LiteralPath $node
        $acl.SetOwner($ownerSid)
        Set-Acl -LiteralPath $node -AclObject $acl
        Assert-That ((Get-Acl -LiteralPath $node).GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $ownerSid.Value) 'Legacy fixture owner differs from TokenUser.'
    }
    Assert-That ((& $legacyManager --version) -eq 'trendproxy 0.1.0') 'Legacy fixture has wrong version.'
    $legacyRecord = @{
        id = $legacyId; managerSha256 = $legacyManagerHash; engineSha256 = $legacyEngineHash
        managerVersion = 'trendproxy 0.1.0'; engineVersion = 'wgproxyrs 0.3.0'
    }
    function Seed-Activation($Current, $Previous) {
        [IO.File]::WriteAllText($activation, (@{schema = 1; current = $Current; previous = $Previous} | ConvertTo-Json -Depth 4 -Compress))
    }
    Seed-Activation $legacyRecord $null
    $legacyDoctor = & $installer -Mode Doctor -InstallName $name | ConvertFrom-Json
    Assert-That ($legacyDoctor.managerVersion -ceq 'trendproxy 0.1.0') 'Wrong version in legacy doctor receipt.'
    Expect-Rejection { Install-Fixture $legacy } 'version mismatch'
    Assert-That ((Get-ActiveId) -eq $legacyId) 'Fresh v0.1 install rejection changed active metadata.'

    # Unsupported prefix and mislabeled checksummed pair cannot activate.
    $fakeRecord = $legacyRecord.Clone()
    $fakeRecord.managerVersion = 'trendproxy 0.1.0-preview'
    Seed-Activation $freshRecord $fakeRecord
    Expect-Rejection { & $installer -Mode Rollback -InstallName $name } 'identifier or version'
    Assert-That ((Get-ActiveId) -eq $first.releaseId) 'Unknown previous version changed active metadata.'
    $fakeRecord.managerVersion = 'trendproxy 0.2.0'
    Seed-Activation $freshRecord $fakeRecord
    Expect-Rejection { & $installer -Mode Rollback -InstallName $name } 'version mismatch'
    Assert-That ((Get-ActiveId) -eq $first.releaseId) 'Mislabeled previous version changed active metadata.'

    # Upgrade genuinely starts from the previously validated old activation.
    Seed-Activation $legacyRecord $null
    $upgrade = Install-Fixture $a
    Assert-That ($upgrade.releaseId -eq $first.releaseId -and $upgrade.managerVersion -ceq 'trendproxy 0.2.0') 'Upgrade failed.'
    $upgradedState = [IO.File]::ReadAllText($activation) | ConvertFrom-Json
    Assert-That ($upgradedState.previous.id -eq $legacyId) 'Upgrade discarded legacy rollback target.'
    $legacyRollback = & $installer -Mode Rollback -InstallName $name | ConvertFrom-Json
    Assert-That ($legacyRollback.releaseId -eq $legacyId -and $legacyRollback.managerVersion -ceq 'trendproxy 0.1.0') 'Legacy rollback did not activate the exact receipt.'
    Assert-That ((& $loader --version) -eq 'trendproxy 0.1.0') 'Launcher did not follow legacy rollback.'
    $rollForward = & $installer -Mode Rollback -InstallName $name | ConvertFrom-Json
    Assert-That ($rollForward.releaseId -eq $first.releaseId -and $rollForward.managerVersion -ceq 'trendproxy 0.2.0') 'Roll-forward failed.'
    Assert-That ((& $loader --version) -eq 'trendproxy 0.2.0') 'Launcher did not follow v0.2 roll-forward.'
    Assert-That ((Get-FileHash -LiteralPath $legacyManager -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $legacyManagerHash) 'Legacy artifact was modified.'

    $again = Install-Fixture $a
    Assert-That ($first.releaseId -eq $again.releaseId) 'Reinstall created a different release.'
    Assert-That ((Get-ActiveId) -eq $first.releaseId) 'Idempotent reinstall modified active release.'
    Expect-Rejection { Install-Fixture $b ('1' * 64) } 'SHA256'
    Expect-Rejection { Install-Fixture $b '' $name $wrongVersion } 'version mismatch'
    Assert-That ((Get-ActiveId) -eq $first.releaseId) 'Failed staged artifacts clobbered installed release.'

    [IO.Directory]::CreateDirectory($unmanaged) | Out-Null
    [IO.File]::WriteAllText((Join-Path $unmanaged 'keep.txt'), 'unmanaged')
    Expect-Rejection { Install-Fixture $a '' $unmanagedName } 'unmanaged'
    Assert-That ([IO.File]::ReadAllText((Join-Path $unmanaged 'keep.txt')) -eq 'unmanaged') 'Unmanaged path changed.'

    $lock = [IO.File]::Open((Join-Path $root 'install.lock'), 'Open', 'ReadWrite', 'None')
    try {
        Expect-Rejection { Install-Fixture $b } 'lock'
        Assert-That ((Get-ActiveId) -eq $first.releaseId) 'Contended installer changed active release.'
    } finally { $lock.Dispose() }

    $second = Install-Fixture $b '' $name $metricsEngine
    Assert-That ($second.engineVersion -eq 'wgproxyrs 0.3.0+trendproxy.metrics.1') 'Exact metrics flavor was not recorded.'
    Assert-That ($second.releaseId -ne $first.releaseId) 'Update did not publish a new pair.'
    $oldEngine = $first.engineExe
    [IO.File]::AppendAllText($oldEngine, 'synthetic damage')
    Expect-Rejection { & $installer -Mode Rollback -InstallName $name } 'SHA256'
    Assert-That ((Get-ActiveId) -eq $second.releaseId) 'Corrupt rollback target changed active release.'
    [IO.File]::Copy($engine, $oldEngine, $true)
    Assert-That ((Get-FileHash -LiteralPath $oldEngine -Algorithm SHA256).Hash -eq $engineHash) 'Fixture repair failed.'
    $rollback = & $installer -Mode Rollback -InstallName $name | ConvertFrom-Json
    Assert-That ($rollback.releaseId -eq $first.releaseId) 'Rollback did not select verified previous pair.'

    # Recovery must work even when the active pair is broken; it must not
    # promote the broken pair as a safe previous target.
    [IO.File]::AppendAllText($first.managerExe, 'synthetic damage')
    $recover = & $installer -Mode Rollback -InstallName $name | ConvertFrom-Json
    Assert-That ($recover.releaseId -eq $second.releaseId) 'Could not recover from damaged active release.'
    $active = [IO.File]::ReadAllText((Join-Path $root 'activation.json')) | ConvertFrom-Json
    Assert-That ($null -eq $active.previous) 'Damaged pair remained a rollback target.'

    $owned = Start-Process -FilePath $second.managerExe -ArgumentList '--hold' -PassThru -WindowStyle Hidden
    try {
        Start-Sleep -Milliseconds 300
        Assert-That (-not $owned.HasExited) 'Live fixture exited unexpectedly.'
        Expect-Rejection { & $installer -Mode Uninstall -InstallName $name } 'running'
        Assert-That ((Get-ActiveId) -eq $second.releaseId) 'Uninstall with a live process changed activation.'
    } finally { if (-not $owned.HasExited) { $owned.Kill(); $owned.WaitForExit() }; $owned.Dispose() }
    $keep = Join-Path $root 'unmanaged.txt'
    [IO.File]::WriteAllText($keep, 'keep')
    $uninstall = & $installer -Mode Uninstall -InstallName $name | ConvertFrom-Json
    Assert-That ($uninstall.status -eq 'uninstalled') 'Uninstall receipt did not confirm.'
    Assert-That (-not [IO.File]::Exists($loader)) 'Managed launcher still present.'
    Assert-That ([IO.File]::Exists($second.managerExe)) 'Uninstall did not preserve release cache.'
    Assert-That ([IO.File]::Exists($legacyManager)) 'Uninstall did not preserve legacy release cache.'
    Assert-That ([IO.File]::ReadAllText($keep) -eq 'keep') 'Uninstall touched unmanaged file.'
    $inactive = & $installer -Mode Doctor -InstallName $name | ConvertFrom-Json
    Assert-That ($inactive.status -eq 'not-installed') 'Doctor reports uninstalled pair as active.'
    'PASS: Native Windows installer smoke (synthetic executables; runtime/IPC not tested).'
} finally {
    foreach ($owned in @($temp, $root, $unmanaged)) {
        if ([IO.Directory]::Exists($owned)) { Remove-Item -LiteralPath $owned -Recurse -Force }
    }
}
