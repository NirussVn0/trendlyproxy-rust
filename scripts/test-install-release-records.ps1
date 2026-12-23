#Requires -Version 5.1
<#
Portable Windows-installer metadata regression. Runs the actual parsed release
record, digest, activation and receipt functions on synthetic PE header files.
The native ACL check and PE execution are mocked; use test-install-windows.ps1
on Windows for those. No Windows installer, real process, or service is run.
#>
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$installer = Join-Path (Split-Path -Parent $PSScriptRoot) 'install.ps1'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($installer, [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) { throw 'Installer syntax error.' }
# Load only the exact definitions exercised here, not the installer body.
foreach ($name in @('managerVersion','managerVersions','engineVersions','maxArtifact','utf8')) {
    $matches = @($ast.EndBlock.Statements | Where-Object {
        $_ -is [Management.Automation.Language.AssignmentStatementAst] -and
            $_.Left -is [Management.Automation.Language.VariableExpressionAst] -and
            $_.Left.VariablePath.UserPath -ceq $name
    })
    if ($matches.Count -ne 1) { throw "Expected one definition of $name." }
    . ([scriptblock]::Create($matches[0].Extent.Text))
}
foreach ($name in @('Get-AttributesOrMissing','Assert-Node','Read-SmallText','Assert-X64Pe',
                     'Assert-Artifact','Get-ReleaseId','Assert-ReleaseRecord',
                     'Get-VerifiedPair','Read-Activation','New-Receipt')) {
    $matches = @($ast.EndBlock.Statements | Where-Object {
        $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name
    })
    if ($matches.Count -ne 1) { throw "Expected one definition of $name." }
    . ([scriptblock]::Create($matches[0].Extent.Text))
}
function Assert-That([bool]$Condition, [string]$What) {
    if (-not $Condition) { throw $What }
}
function Expect-Rejection([scriptblock]$Step, [string]$Diagnostic) {
    try { & $Step | Out-Null } catch {
        if ($_.Exception.Message -notlike "*$Diagnostic*") { throw }
        return
    }
    throw "Expected refusal: $Diagnostic"
}

# Deliberately stub only native boundaries. The production digest/PE header
# and activation readers execute unmodified; mock version checks are bound to
# the hashed fixture path, so a mismatched version field cannot pass.
function Assert-Acl([string]$Path, [switch]$Private) {}
$fixtureVersions = @{}
function Get-PinnedVersion([string]$Executable, [string[]]$Expected) {
    $actual = $fixtureVersions[$Executable]
    if ($null -eq $actual -or $Expected -cnotcontains $actual) { throw 'Synthetic version mismatch.' }
    return $actual
}
function New-Pe([int]$Tag) {
    $bytes = [byte[]]::new(128)
    $bytes[0] = 0x4d; $bytes[1] = 0x5a
    $bytes[0x3c] = 64
    $bytes[64] = 0x50; $bytes[65] = 0x45
    $bytes[68] = 0x64; $bytes[69] = 0x86
    $bytes[84] = 2; $bytes[86] = 2
    $bytes[88] = 0x0b; $bytes[89] = 2
    $bytes[100] = [byte]$Tag
    return ,$bytes
}
function New-Pair([string]$Version, [int]$Tag) {
    $sourceManager = Join-Path $root ('fixture-manager-' + $Tag)
    $sourceEngine = Join-Path $root ('fixture-engine-' + $Tag)
    [IO.File]::WriteAllBytes($sourceManager, (New-Pe $Tag))
    [IO.File]::WriteAllBytes($sourceEngine, (New-Pe 255))
    $mh = (Get-FileHash -Algorithm SHA256 -LiteralPath $sourceManager).Hash.ToLowerInvariant()
    $eh = (Get-FileHash -Algorithm SHA256 -LiteralPath $sourceEngine).Hash.ToLowerInvariant()
    $id = Get-ReleaseId $mh $eh
    $directory = Join-Path $releases $id
    [IO.Directory]::CreateDirectory($directory) | Out-Null
    $manager = Join-Path $directory 'trendproxy.exe'
    $engine = Join-Path $directory 'wgproxyrs.exe'
    [IO.File]::Move($sourceManager, $manager)
    [IO.File]::Move($sourceEngine, $engine)
    $fixtureVersions[$manager] = $Version
    $fixtureVersions[$engine] = 'wgproxyrs 0.3.0'
    return @{ id=$id; managerSha256=$mh; engineSha256=$eh; managerVersion=$Version; engineVersion='wgproxyrs 0.3.0' }
}
$root = Join-Path ([IO.Path]::GetTempPath()) ('trendproxy-records-' + [Guid]::NewGuid().ToString('N'))
$releases = Join-Path $root 'releases'
$launcher = Join-Path $root 'trendproxy.ps1'
$activation = Join-Path $root 'activation.json'
try {
    [IO.Directory]::CreateDirectory($releases) | Out-Null
    $old = New-Pair 'trendproxy 0.1.0' 1
    $new = New-Pair 'trendproxy 0.2.0' 2
    [IO.File]::WriteAllText($activation, (@{schema=1; current=$new; previous=$old} | ConvertTo-Json -Depth 4 -Compress))
    $state = Read-Activation
    Assert-That ($state.current.id -ceq $new.id -and $state.previous.id -ceq $old.id) 'Old activation rejected.'
    $pair = Get-VerifiedPair $state.previous -CheckVersion
    $receipt = New-Receipt 'rolled-back' $state.previous $pair $true | ConvertFrom-Json
    Assert-That ($receipt.managerVersion -ceq 'trendproxy 0.1.0' -and $receipt.releaseId -ceq $old.id) 'Legacy rollback receipt is wrong.'
    Assert-That (-not $receipt.nativeRuntimeVerified) 'Fixture must not report native runtime acceptance.'
    Get-VerifiedPair $state.current -CheckVersion | Out-Null
    $bad = $old.Clone()
    $bad.managerVersion = 'trendproxy 0.1.0-extra'
    Expect-Rejection { Assert-ReleaseRecord $bad } 'identifier or version'
    $bad.managerVersion = @('trendproxy 0.1.0')
    Expect-Rejection { Assert-ReleaseRecord $bad } 'identifier or version'
    $bad.managerVersion = 'trendproxy 0.2.0'
    Expect-Rejection { Get-VerifiedPair $bad -CheckVersion } 'version mismatch'
    $bad.managerVersion = 'trendproxy 0.1.0'
    $bad.id = $new.id
    Expect-Rejection { Assert-ReleaseRecord $bad } 'identifier or version'
    [IO.File]::AppendAllText($pair.engineExe, 'tampered fixture')
    Expect-Rejection { Get-VerifiedPair $old -CheckVersion } 'SHA256'
    Assert-That ((Read-Activation).current.id -ceq $new.id) 'Verification mutated active metadata.'
    'PASS: mixed exact release records, receipt, wrong version/digest/type refusal (synthetic PE; native runtime/ACL not tested).'
} finally {
    if ([IO.Directory]::Exists($root)) { Remove-Item -LiteralPath $root -Recurse -Force }
}
