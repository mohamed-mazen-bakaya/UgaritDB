<#
.SYNOPSIS
    Stops and removes the UgaritDBMS Windows Service. Preserves data_dir by default.
#>
[CmdletBinding()]
param(
    [string]$ServiceName = "UgaritDBMS",
    [string]$DataDir = "C:\ProgramData\Ugarit-DBMS\data",
    [switch]$PurgeData
)

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Uninstall-UgaritService.ps1 must be run from an elevated Administrator PowerShell session."
}

$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne "Stopped") {
        Stop-Service -Name $ServiceName -Force
        $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
    }
    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe delete failed with exit code $LASTEXITCODE"
    }
    Write-Host "Service '$ServiceName' removed."
}
else {
    Write-Host "Service '$ServiceName' is not installed."
}

if ($PurgeData -and (Test-Path $DataDir)) {
    Remove-Item -Recurse -Force -Path $DataDir
    Write-Host "Removed data directory: $DataDir"
}
