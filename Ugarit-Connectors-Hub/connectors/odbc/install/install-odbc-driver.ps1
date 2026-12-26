#Requires -RunAsAdministrator
# Registers the UgaritDB ODBC driver for all users, or removes it with -Remove.
# The driver stays in this folder, so choose the folder before you run this.
param([switch]$Remove)
$ErrorActionPreference = 'Stop'
$root = 'HKLM:\SOFTWARE\ODBC\ODBCINST.INI'
$name = 'UgaritDB'
if ($Remove) {
    if (Test-Path "$root\$name") { Remove-Item "$root\$name" }
    Remove-ItemProperty "$root\ODBC Drivers" -Name $name -ErrorAction SilentlyContinue
    "The driver $name was removed."
    exit
}
$driver = Join-Path (Split-Path $PSScriptRoot) 'bin\ugaritodbc.dll'
if (-not (Test-Path $driver)) { throw "$driver was not found" }
New-Item "$root\$name" -Force | Out-Null
$values = @{ Driver = $driver; Setup = $driver; APILevel = '1'; ConnectFunctions = 'YYN'; DriverODBCVer = '03.80'; FileUsage = '0'; SQLLevel = '1' }
foreach ($key in $values.Keys) { Set-ItemProperty "$root\$name" -Name $key -Value $values[$key] }
if (-not (Test-Path "$root\ODBC Drivers")) { New-Item "$root\ODBC Drivers" | Out-Null }
Set-ItemProperty "$root\ODBC Drivers" -Name $name -Value 'Installed'
"The driver $name was installed: $driver"
