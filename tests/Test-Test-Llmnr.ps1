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

# Disabling, with stand-ins for everything that writes: nothing is changed here
function Invoke-Change {
    param([bool]$Apply, [int]$NetbiosReturn = 0)
    $script:Writes = @()
    function Test-Path { $true }
    function New-Item { $script:Writes += 'key' }
    function New-ItemProperty { param($Path, $Name, $Value, $PropertyType, [switch]$Force) $script:Writes += "$Name=$Value" }
    function Get-CimInstance { [pscustomobject]@{ TcpipNetbiosOptions = 0; Index = 1 }; [pscustomobject]@{ TcpipNetbiosOptions = 2; Index = 2 } }
    function Invoke-CimMethod {
        param([Parameter(ValueFromPipeline)]$InputObject, $MethodName, $Arguments)
        process { $script:Writes += "$MethodName $($InputObject.Index)=$($Arguments.TcpipNetbiosOptions)"; [pscustomobject]@{ ReturnValue = $NetbiosReturn } }
    }
    & $Read $Apply
}

$answer = Invoke-Change -Apply $false
Assert 'without -Disable nothing is written' ($script:Writes.Count -eq 0 -and -not $answer.Changes)

$answer = Invoke-Change -Apply $true
Assert 'NetBIOS is turned off only on the adapter that has it on' (@($script:Writes -like 'SetTcpipNetbios*') -join '|' -eq 'SetTcpipNetbios 1=2')
if ((Get-RegistryState $answer.Llmnr) -eq 'Enabled') { Assert 'LLMNR value is written' ($script:Writes -contains 'EnableMulticast=0') }
if ((Get-RegistryState $answer.Mdns) -eq 'Enabled') { Assert 'mDNS value is written' ($script:Writes -contains 'EnableMDNS=0') }
Assert 'no problem is reported when every change works' (-not $answer.Problems)

$answer = Invoke-Change -Apply $true -NetbiosReturn 91
Assert 'a refused NetBIOS change is a problem' (($answer.Problems -join '|') -like '*NetBIOS*91*')

$output = powershell -NoProfile -ExecutionPolicy Bypass -File $Script -Disable -WhatIf
Assert '-Disable -WhatIf changes nothing and still checks' (($output -join "`n") -like '*What if*' -and ($output -join "`n") -notlike '*Changed:*')

if ($script:Failed) { Write-Host "$script:Failed failed"; exit 1 }
Write-Host 'All passed'
exit 0
