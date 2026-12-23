# Shared by the native Windows artifact builder and its executable-resolution test.
function Resolve-BuildApplication([string]$Name) {
    # Get-Command may return multiple ApplicationInfo records even for an exact
    # name. Select the first in normal command search order before reading Source.
    $application = Get-Command -Name $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $application) { throw "Required build application not found: $Name" }
    [string]$source = $application.Source
    if ([string]::IsNullOrWhiteSpace($source) -or -not (Test-Path -LiteralPath $source -PathType Leaf)) {
        throw "Required build application is not a file: $Name"
    }
    return $source
}

function Invoke-BuildApplication([string]$Executable, [string[]]$Arguments, [string]$Failure) {
    # Check the native exit code consistently in Windows PowerShell and pwsh,
    # irrespective of a caller's PSNativeCommandUseErrorActionPreference.
    $PSNativeCommandUseErrorActionPreference = $false
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Failure (exit $LASTEXITCODE)" }
}
