<#
.SYNOPSIS
    Initializes Ugarit-DBMS data/config directories with strict NTFS ACLs and
    registers the UgaritDBMS Windows Service using DPAPI user-scope secrets.

.NOTES
    Run as Administrator.
    When running the service under LocalSystem (default), run this script as an
    elevated LocalSystem/Administrator session or note that DPAPI user scope is
    bound to the account that runs `ugarit-admin protect-secret` and `init`.
    If you configure a dedicated service account, run `ugarit-admin init` and
    `ugarit-admin protect-secret` under that same service account.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "C:\Program Files\Ugarit-DBMS",
    [string]$DataDir = "C:\ProgramData\Ugarit-DBMS\data",
    [string]$ConfigDir = "C:\ProgramData\Ugarit-DBMS\config",
    [string]$TlsDir = "C:\ProgramData\Ugarit-DBMS\tls",
    [string]$ServiceName = "UgaritDBMS",
    [string]$ListenAddress = "127.0.0.1",
    [int]$Port = 5433,
    [string]$AdminUser = "operator",
    [Parameter(Mandatory = $true)][string]$CertFile,
    [Parameter(Mandatory = $true)][string]$KeyFile,
    [ValidateSet("dpapi", "auto", "file0600")][string]$KeystoreMode = "dpapi"
)

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Install-UgaritService.ps1 must be run from an elevated Administrator PowerShell session."
}

$AdminExe = Join-Path $InstallDir "bin\ugarit-admin.exe"
$ServerExe = Join-Path $InstallDir "bin\ugarit-server.exe"
if (-not (Test-Path $AdminExe) -or -not (Test-Path $ServerExe)) {
    throw "Ugarit-DBMS binaries not found under $InstallDir\bin"
}
if (-not (Test-Path $CertFile) -or -not (Test-Path $KeyFile)) {
    throw "TLS certificate or private key file not found."
}

foreach ($d in @($DataDir, $ConfigDir, $TlsDir)) {
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    & icacls $d /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to apply strict NTFS ACLs on $d"
    }
}

$securePw = Read-Host -Prompt "Enter Ugarit-DBMS admin password (min 12 chars)" -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePw)
try {
    $plainPw = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    if ([string]::IsNullOrEmpty($plainPw) -or $plainPw.Length -lt 12) {
        throw "Admin password must be at least 12 characters."
    }

    $manifestPath = Join-Path $DataDir "manifest.json"
    if (-not (Test-Path $manifestPath)) {
        $plainPw | & $AdminExe init --data-dir $DataDir --admin-user $AdminUser --admin-password-stdin --keystore-mode $KeystoreMode
        if ($LASTEXITCODE -ne 0) {
            throw "ugarit-admin init failed with exit code $LASTEXITCODE"
        }
    }

    $dpapiPath = Join-Path $ConfigDir "admin.dpapi"
    $plainPw | & $AdminExe protect-secret --out $dpapiPath
    if ($LASTEXITCODE -ne 0) {
        throw "ugarit-admin protect-secret failed with exit code $LASTEXITCODE"
    }
}
finally {
    if ($bstr -ne [IntPtr]::Zero) {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
    $plainPw = $null
    [GC]::Collect()
}

$confPath = Join-Path $ConfigDir "ugarit-server.conf"
@"
data_dir = $DataDir
listen = $ListenAddress
port = $Port
cert = $CertFile
key = $KeyFile
client_cert_mode = none
admin_user = $AdminUser
admin_password_dpapi_file = $dpapiPath
keystore_mode = $KeystoreMode
workers = 8
queue = 16
"@ | Set-Content -Path $confPath -Encoding UTF8

& icacls $confPath /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" | Out-Null

$binPath = "`"$ServerExe`" --windows-service --service-name $ServiceName --config `"$confPath`""
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne "Stopped") {
        Stop-Service -Name $ServiceName -Force
        $existing.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
    }
    & sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 1
}

& sc.exe create $ServiceName "binPath=" $binPath "start=" "auto" "DisplayName=" "Ugarit-DBMS Server" | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "sc.exe create failed with exit code $LASTEXITCODE"
}
& sc.exe description $ServiceName "Ugarit-DBMS durable relational database server (TLS 1.3 + SCRAM-SHA-256-PLUS)." | Out-Null
& sc.exe failure $ServiceName "reset=" 86400 "actions=" "restart/5000/restart/10000/restart/30000" | Out-Null

Write-Host "Service '$ServiceName' registered. Start it with: Start-Service -Name $ServiceName"
