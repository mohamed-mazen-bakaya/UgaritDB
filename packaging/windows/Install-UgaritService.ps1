<#
.SYNOPSIS
    Initializes Ugarit-DBMS data/config directories with strict NTFS ACLs and
    registers the UgaritDBMS Windows Service using DPAPI user-scope secrets.

.NOTES
    Run as Administrator.
    DPAPI user-scope secrets (admin.dpapi and DPAPI keystore) and strict
    owner-only ACLs require `ugarit-admin init`, `ugarit-admin protect-secret`,
    and the Windows Service to run under the exact same Windows account:
      - Dedicated service account (recommended): pass -ServiceCredential (Get-Credential -UserName '.\ugarit_svc')
      - Current account: pass -UseCurrentAccount
      - LocalSystem (NT AUTHORITY\SYSTEM): run this script from a SYSTEM session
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
    [ValidateSet("dpapi", "auto", "file0600")][string]$KeystoreMode = "dpapi",
    [PSCredential]$ServiceCredential = $null,
    [switch]$UseCurrentAccount
)

$ErrorActionPreference = "Stop"

$currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($currentIdentity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Install-UgaritService.ps1 must be run from an elevated Administrator PowerShell session."
}

$isLocalSystem = ($currentIdentity.User.Value -eq "S-1-5-18")
if ($null -eq $ServiceCredential) {
    if ($UseCurrentAccount -and -not $isLocalSystem) {
        $ServiceCredential = Get-Credential -UserName $currentIdentity.Name -Message "Enter the Windows password for the Ugarit-DBMS Windows Service account"
    } elseif (-not $isLocalSystem) {
        throw @"
DPAPI user-scope secrets (admin.dpapi and DPAPI keystore) and strict owner-only ACL checks require ugarit-admin init, ugarit-admin protect-secret, and the Windows Service to run under the same Windows account.

Choose one of the following:
  1. Dedicated service account (recommended):
     .\Install-UgaritService.ps1 ... -ServiceCredential (Get-Credential -UserName '.\ugarit_svc')
  2. Current Windows account:
     .\Install-UgaritService.ps1 ... -UseCurrentAccount
  3. LocalSystem (NT AUTHORITY\SYSTEM):
     Run this script from a SYSTEM session (for example, PsExec -s -i powershell.exe or a SYSTEM Scheduled Task).
"@
    }
}

$AdminExe = Join-Path $InstallDir "bin\ugarit-admin.exe"
$ServerExe = Join-Path $InstallDir "bin\ugarit-server.exe"
if (-not (Test-Path $AdminExe) -or -not (Test-Path $ServerExe)) {
    throw "Ugarit-DBMS binaries not found under $InstallDir\bin"
}
if (-not (Test-Path $CertFile) -or -not (Test-Path $KeyFile)) {
    throw "TLS certificate or private key file not found."
}

$svcSid = $null
$scObj = $null
$psiDomain = $null
$svcUser = $null
$ntAccountName = "NT AUTHORITY\SYSTEM"

if ($null -ne $ServiceCredential) {
    if ($null -eq $ServiceCredential.Password -or $ServiceCredential.Password.Length -eq 0) {
        throw "ServiceCredential must include a non-empty password for the Windows Service account."
    }
    $netCred = $ServiceCredential.GetNetworkCredential()
    $svcDomain = $netCred.Domain
    $svcUser = $netCred.UserName
    if ([string]::IsNullOrEmpty($svcDomain)) {
        if ($svcUser -like "*@*") {
            $scObj = $svcUser
            $ntAccountName = $svcUser
            $psiDomain = ""
        } else {
            $scObj = ".\$svcUser"
            $ntAccountName = "$env:COMPUTERNAME\$svcUser"
            $psiDomain = $env:COMPUTERNAME
        }
    } elseif ($svcDomain -eq ".") {
        $scObj = ".\$svcUser"
        $ntAccountName = "$env:COMPUTERNAME\$svcUser"
        $psiDomain = $env:COMPUTERNAME
    } else {
        $scObj = "$svcDomain\$svcUser"
        $ntAccountName = "$svcDomain\$svcUser"
        $psiDomain = $svcDomain
    }
    $svcSid = (New-Object System.Security.Principal.NTAccount($ntAccountName)).Translate([System.Security.Principal.SecurityIdentifier]).Value
}

function Format-WindowsArguments {
    param([string[]]$ArgList)
    $quoted = foreach ($arg in $ArgList) {
        if ($arg -match '[\s"]') {
            '"' + ($arg -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"'
        } else {
            $arg
        }
    }
    return ($quoted -join ' ')
}

function Invoke-UgaritAdmin {
    param(
        [string]$FilePath,
        [string[]]$ArgumentList,
        [string]$StdinText,
        [PSCredential]$Credential,
        [string]$Domain,
        [string]$UserName,
        [string]$WorkingDirectory
    )
    if ($null -eq $Credential) {
        $StdinText | & $FilePath @ArgumentList
        if ($LASTEXITCODE -ne 0) {
            throw "$FilePath failed with exit code $LASTEXITCODE"
        }
        return
    }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = Format-WindowsArguments -ArgList $ArgumentList
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UserName = $UserName
    if (-not [string]::IsNullOrEmpty($Domain)) {
        $psi.Domain = $Domain
    }
    $psi.Password = $Credential.Password
    $psi.UseShellExecute = $false
    $psi.LoadUserProfile = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    if (-not $proc.Start()) {
        throw "Failed to start $FilePath as $ntAccountName"
    }
    try {
        $proc.StandardInput.Write($StdinText + "`n")
        $proc.StandardInput.Close()
        $stdout = $proc.StandardOutput.ReadToEnd()
        $stderr = $proc.StandardError.ReadToEnd()
        $proc.WaitForExit()
        if (-not [string]::IsNullOrWhiteSpace($stdout)) {
            Write-Host $stdout.TrimEnd()
        }
        if ($proc.ExitCode -ne 0) {
            if (-not [string]::IsNullOrWhiteSpace($stderr)) {
                Write-Warning $stderr.TrimEnd()
            }
            throw "$FilePath failed with exit code $($proc.ExitCode)"
        }
    } finally {
        $proc.Dispose()
    }
}

function Grant-ServiceLogonRight {
    param([string]$AccountSid)
    if ([string]::IsNullOrEmpty($AccountSid)) {
        return
    }
    $tmpDir = Join-Path $env:TEMP ("ugarit-secedit-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
    try {
        $infPath = Join-Path $tmpDir "sec.inf"
        $sdbPath = Join-Path $tmpDir "sec.sdb"
        & secedit.exe /export /cfg $infPath /areas USER_RIGHTS | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $infPath)) {
            throw "secedit /export failed with exit code $LASTEXITCODE"
        }
        $lines = Get-Content -Path $infPath
        $sidToken = "*$AccountSid"
        $found = $false
        $updated = foreach ($line in $lines) {
            if ($line -match '^\s*SeServiceLogonRight\s*=\s*(.*)$') {
                $found = $true
                $existing = $Matches[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }
                if ($existing -contains $sidToken) {
                    $line
                } else {
                    "SeServiceLogonRight = " + (($existing + $sidToken) -join ',')
                }
            } else {
                $line
            }
        }
        if (-not $found) {
            $updated = @($updated) + "SeServiceLogonRight = $sidToken"
        }
        [System.IO.File]::WriteAllLines($infPath, $updated, [System.Text.Encoding]::Unicode)
        & secedit.exe /configure /db $sdbPath /cfg $infPath /areas USER_RIGHTS | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "secedit /configure failed with exit code $LASTEXITCODE"
        }
    } catch {
        Write-Warning "Could not automatically grant SeServiceLogonRight to ${ntAccountName}: $($_.Exception.Message)"
    } finally {
        Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
    }
}

foreach ($d in @($DataDir, $ConfigDir, $TlsDir)) {
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    if ($null -ne $svcSid) {
        & icacls $d /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*${svcSid}:(OI)(CI)F" | Out-Null
    } else {
        & icacls $d /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to apply strict NTFS ACLs on $d"
    }
}

if ($null -ne $svcSid) {
    & icacls $KeyFile /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" "*${svcSid}:R" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to apply strict NTFS ACLs on TLS private key $KeyFile"
    }
    & icacls $CertFile /grant "*${svcSid}:R" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to grant read access on TLS certificate $CertFile"
    }
} else {
    & icacls $KeyFile /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to apply strict NTFS ACLs on TLS private key $KeyFile"
    }
}

$dpapiPath = Join-Path $ConfigDir "admin.dpapi"
$securePw = Read-Host -Prompt "Enter Ugarit-DBMS admin password (min 12 chars)" -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePw)
$plainPw = $null
try {
    $plainPw = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    if ([string]::IsNullOrEmpty($plainPw) -or $plainPw.Length -lt 12) {
        throw "Admin password must be at least 12 characters."
    }

    $manifestPath = Join-Path $DataDir "manifest.json"
    if (-not (Test-Path $manifestPath)) {
        Invoke-UgaritAdmin -FilePath $AdminExe `
            -ArgumentList @("init", "--data-dir", $DataDir, "--admin-user", $AdminUser, "--admin-password-stdin", "--keystore-mode", $KeystoreMode) `
            -StdinText $plainPw `
            -Credential $ServiceCredential `
            -Domain $psiDomain `
            -UserName $svcUser `
            -WorkingDirectory $InstallDir
    }

    if (Test-Path $dpapiPath) {
        Remove-Item -Force $dpapiPath
    }
    Invoke-UgaritAdmin -FilePath $AdminExe `
        -ArgumentList @("protect-secret", "--out", $dpapiPath) `
        -StdinText $plainPw `
        -Credential $ServiceCredential `
        -Domain $psiDomain `
        -UserName $svcUser `
        -WorkingDirectory $InstallDir
}
finally {
    if ($bstr -ne [IntPtr]::Zero) {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
    $plainPw = $null
    [GC]::Collect()
}

$confPath = Join-Path $ConfigDir "ugarit-server.conf"
$confContent = @"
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
"@ + "`r`n"
[System.IO.File]::WriteAllText($confPath, $confContent, (New-Object System.Text.UTF8Encoding($false)))

if ($null -ne $svcSid) {
    & icacls $confPath /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" "*${svcSid}:R" | Out-Null
} else {
    & icacls $confPath /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" | Out-Null
}
if ($LASTEXITCODE -ne 0) {
    throw "Failed to apply strict NTFS ACLs on $confPath"
}

if ($null -ne $svcSid) {
    Grant-ServiceLogonRight -AccountSid $svcSid
}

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

if ($null -ne $ServiceCredential) {
    $svcBstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($ServiceCredential.Password)
    $svcPlainPass = $null
    try {
        $svcPlainPass = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($svcBstr)
        & sc.exe create $ServiceName "binPath=" $binPath "start=" "auto" "obj=" $scObj "password=" $svcPlainPass "DisplayName=" "Ugarit-DBMS Server" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "sc.exe create failed with exit code $LASTEXITCODE"
        }
    } finally {
        if ($svcBstr -ne [IntPtr]::Zero) {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($svcBstr)
        }
        $svcPlainPass = $null
        [GC]::Collect()
    }
} else {
    & sc.exe create $ServiceName "binPath=" $binPath "start=" "auto" "DisplayName=" "Ugarit-DBMS Server" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe create failed with exit code $LASTEXITCODE"
    }
}
& sc.exe description $ServiceName "Ugarit-DBMS durable relational database server (TLS 1.3 + SCRAM-SHA-256-PLUS)." | Out-Null
& sc.exe failure $ServiceName "reset=" 86400 "actions=" "restart/5000/restart/10000/restart/30000" | Out-Null

Write-Host "Service '$ServiceName' registered under account '$ntAccountName'. Start it with: Start-Service -Name $ServiceName"
