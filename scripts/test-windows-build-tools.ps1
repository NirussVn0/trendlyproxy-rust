#Requires -Version 5.1
# Synthetic executable resolution/exit checks. No install or real build.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'windows-build-tools.ps1')
function Assert-That([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
function Expect-Rejection([scriptblock]$Step, [string]$Diagnostic) {
    $rejected = $false
    try { & $Step | Out-Null } catch {
        if ($_.Exception.Message -notlike "*$Diagnostic*") { throw }
        $rejected = $true
    }
    Assert-That $rejected "Expected refusal: $Diagnostic"
}
$nativeWindows = $env:OS -eq 'Windows_NT'
$temp = Join-Path ([IO.Path]::GetTempPath()) ('TrendProxy PATH fixtures ' + [Guid]::NewGuid().ToString('N'))
$oldPath = $env:PATH
$oldTarget = $env:CARGO_TARGET_DIR
function Build-Fixture([string]$Destination, [string]$Tag) {
    if ($nativeWindows) {
        $source = "$Destination.cs"
        @"
using System;
static class Fixture {
    static int Main(string[] args) {
        Console.WriteLine("$Tag");
        if (args.Length > 0) Console.WriteLine(args[0]);
        if (Array.IndexOf(args, "status") >= 0 || (args.Length > 0 && args[0] == "fail")) return 23;
        return 0;
    }
}
"@ | Set-Content -LiteralPath $source -Encoding ASCII
        & $compiler /nologo /target:exe '/platform:x64' "/out:$Destination" $source
        if ($LASTEXITCODE -ne 0) { throw 'Fixture compiler failed.' }
    } else {
        # Linux only tests PowerShell's name resolution and native process
        # argument/exit behavior; these are not Windows PE fixtures.
        @"
#!/bin/sh
printf '%s\n' '$Tag' "`$1"
if [ "`$1" = fail ]; then exit 23; fi
exit 0
"@ | Set-Content -LiteralPath $Destination -Encoding ASCII
        & chmod +x $Destination
        if ($LASTEXITCODE -ne 0) { throw 'Fixture permission setup failed.' }
    }
}
try {
    if ($nativeWindows) {
        $compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
        Assert-That ([IO.File]::Exists($compiler)) 'Windows x64 C# fixture compiler required.'
    }
    $first = Join-Path $temp 'first directory'
    $second = Join-Path $temp 'second directory'
    [IO.Directory]::CreateDirectory($first) | Out-Null
    [IO.Directory]::CreateDirectory($second) | Out-Null
    $name = 'trendproxy-path-fixture-' + [Guid]::NewGuid().ToString('N') + '.exe'
    $a = Join-Path $first $name
    $b = Join-Path $second $name
    Build-Fixture $a 'first'
    Build-Fixture $b 'second'
    $separator = [IO.Path]::PathSeparator
    $env:PATH = "$first$separator$second$separator$oldPath"
    $candidates = @(Get-Command -Name $name -CommandType Application -All)
    Assert-That ($candidates.Count -eq 2) 'Fixture must expose two applications.'
    $chosen = Resolve-BuildApplication $name
    Assert-That (($chosen -is [string]) -and $chosen -eq $a) 'Resolver did not return one first PATH file.'
    $actual = @(Invoke-BuildApplication $chosen @('literal with spaces') 'fixture invocation failed')
    Assert-That ($actual.Count -eq 2 -and $actual[0] -eq 'first' -and $actual[1] -eq 'literal with spaces') 'Unexpected executable or altered argument boundaries.'
    Expect-Rejection { Resolve-BuildApplication ('missing-' + [Guid]::NewGuid().ToString('N') + '.exe') } 'Required build application not found:'
    $env:PATH = "$second$separator$first$separator$oldPath"
    $chosen = Resolve-BuildApplication $name
    $actual = @(Invoke-BuildApplication $chosen @('reverse selection') 'fixture invocation failed')
    Assert-That ($chosen -eq $b -and $actual.Count -eq 2 -and $actual[0] -eq 'second') 'PATH order not respected.'
    # Keep a real expected nonzero native exit last in the cross-platform
    # checks; the Windows build preflight below also rejects native exit 23.
    Expect-Rejection { Invoke-BuildApplication $chosen @('fail') 'fixture failure' } 'fixture failure (exit 23)'
    Write-Output 'PASS: duplicate executable PATH selection, spaces, argument boundaries, reversed order, missing command, native nonzero exit.'
    if ($nativeWindows) {
        # Exercise the real build entry point with isolated copies of both
        # applications. Refuse a failed clean-checkout probe before any source
        # archive read, build, or artifact output. No genuine tool is replaced.
        foreach ($directory in @($first, $second)) {
            foreach ($tool in @('git.exe','cargo.exe','tar.exe')) {
                Copy-Item -LiteralPath $a -Destination (Join-Path $directory $tool)
            }
            Build-Fixture (Join-Path $directory 'rustup.exe') 'rustc 1.98.1 (fixture only)'
        }
        $env:PATH = "$first$separator$second$separator$oldPath"
        $build = Join-Path $PSScriptRoot 'build-windows.ps1'
        $output = Join-Path $temp 'must not exist'
        $unread = Join-Path $temp 'must not read.crate'
        Expect-Rejection { & $build -OutputDir $output -Offline -LocalCrate $unread } 'Cannot verify clean committed checkout. (exit 23)'
        Assert-That (-not (Test-Path -LiteralPath $output)) 'Failed Git preflight must not publish artifacts.'
        Write-Output 'PASS: native artifact builder stops on failed Git clean-checkout preflight.'
    }
} finally {
    $env:PATH = $oldPath
    $env:CARGO_TARGET_DIR = $oldTarget
    if ([IO.Directory]::Exists($temp)) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
# The last intentionally rejected native process may leave LASTEXITCODE=23.
# Only report success after every assertion and the finally cleanup completed.
# A terminating assertion, unexpected exception, or cleanup error never reaches here.
Assert-That (-not (Test-Path -LiteralPath $temp)) 'Fixture cleanup incomplete.'
exit 0
