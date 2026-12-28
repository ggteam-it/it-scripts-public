# Checks for Test-Llmnr.ps1. Reads this computer's registry only; no network.
# Run: powershell -File .\tests\Test-Test-Llmnr.ps1
$ErrorActionPreference = 'Stop'
$Script = Join-Path $PSScriptRoot '..\Test-Llmnr\Test-Llmnr.ps1'
. $Script

$script:Failed = 0
function Assert {
    param([string]$Name, [bool]$Condition)
    if ($Condition) { Write-Host "ok    $Name" }
    else { Write-Host "FAIL  $Name"; $script:Failed++ }
}

Assert 'value 0 is disabled' ((Get-RegistryState -Value 0) -eq 'Disabled')
Assert 'value 1 is enabled' ((Get-RegistryState -Value 1) -eq 'Enabled')
Assert 'missing value is enabled' ((Get-RegistryState -Value $null) -eq 'Enabled')
Assert 'string "0" is enabled' ((Get-RegistryState -Value '0') -eq 'Enabled')

Assert 'every adapter off is disabled' ((Get-NetbiosState -Option 2, 2) -eq 'Disabled')
Assert 'one adapter on is enabled' ((Get-NetbiosState -Option 2, 1) -eq 'Enabled')
Assert 'DHCP default (0) is enabled' ((Get-NetbiosState -Option 0) -eq 'Enabled')
Assert 'adapter without a value is enabled' ((Get-NetbiosState -Option 2, $null) -eq 'Enabled')
Assert 'no adapter is unknown' ((Get-NetbiosState -Option @()) -eq 'Unknown')

Assert 'all disabled gives 0' ((Get-LlmnrExitCode -State 'Disabled', 'Disabled') -eq 0)
Assert 'one enabled gives 1' ((Get-LlmnrExitCode -State 'Disabled', 'Enabled') -eq 1)
Assert 'unknown beats enabled' ((Get-LlmnrExitCode -State 'Enabled', 'Unknown') -eq 3)

$names = @(Split-ComputerList -Value 'a, b', 'A', ' ')
Assert 'comma list is split, trimmed and unique' (($names -join '|') -eq 'a|b')

powershell -NoProfile -ExecutionPolicy Bypass -File $Script -ComputerName ' ' | Out-Null
Assert 'empty -ComputerName exits 2' ($LASTEXITCODE -eq 2)

$output = powershell -NoProfile -ExecutionPolicy Bypass -File $Script
$code = $LASTEXITCODE
Assert 'local run exits 0 or 1' ($code -in 0, 1)
$text = $output -join "`n"
foreach ($protocol in 'LLMNR', 'mDNS', 'NetBIOS') {
    Assert "local run prints a $protocol line" ($text -match "(?m)^${protocol}: (Disabled|Enabled)")
}
Assert 'exit code matches the lines' (($code -eq 1) -eq ($text -match ': Enabled'))

if ($script:Failed) { Write-Host "$script:Failed failed"; exit 1 }
Write-Host 'All passed'
exit 0
