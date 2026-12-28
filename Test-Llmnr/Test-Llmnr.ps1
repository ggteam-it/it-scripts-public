<#
.SYNOPSIS
    Test-Llmnr.ps1 1.0.0 - checks that LLMNR is disabled. Changes no settings.

.DESCRIPTION
    LLMNR counts as disabled only when the policy value EnableMulticast is the
    DWORD 0 under HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient (Group
    Policy "Turn off multicast name resolution"). A missing value or any other
    value counts as enabled.

    Without -ComputerName this computer is checked (PDQ Deploy). With it, the
    same value is read on each computer over PowerShell remoting and written to
    a CSV file. Windows PowerShell 5.1.

    Exit code (with several computers the highest wins):
      0 = disabled
      1 = enabled
      2 = script error
      3 = a computer could not be checked

.PARAMETER ComputerName
    Computers to check: a list, or one comma separated text.

.PARAMETER Credential
    Account for the remote computers.

.PARAMETER CsvPath
    CSV file. With -ComputerName the default is
    %ProgramData%\LlmnrCheck\LlmnrCheck_<time>.csv.

.PARAMETER MailTo
    Who gets the -Debug mail. Also -MailFrom and -SmtpServer; all three can be
    set in gab_scripts.settings.psd1 instead.

.EXAMPLE
    .\Test-Llmnr.ps1

.EXAMPLE
    .\Test-Llmnr.ps1 -ComputerName (Get-Content .\pcs.txt)
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName = @(),
    [pscredential]$Credential,
    [string]$CsvPath,
    [string[]]$MailTo,
    [string]$MailFrom,
    [string]$SmtpServer,
    [Alias('Report')]
    [switch]$SendReport
)

# -Report: send this run to InfraPortal (through Send-PortalReport.ps1)
if ($SendReport -and -not $env:PORTAL_REPORT_ACTIVE -and $MyInvocation.InvocationName -ne '.') {
    $PortalReport = @("$PSScriptRoot\..\Send-PortalReport.ps1", "$PSScriptRoot\Send-PortalReport.ps1") |
        Where-Object { $PSScriptRoot -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
    if ($PortalReport) {
        & $PortalReport -ScriptPath $PSCommandPath -Parameters $PSBoundParameters -Rest $args
        exit $LASTEXITCODE
    }
    Write-Warning '-Report: Send-PortalReport.ps1 is not next to this script or one folder up. Nothing is sent.'
}

function Get-LlmnrState {
    param($Value)
    if ($Value -is [int] -and $Value -eq 0) { 'Disabled' } else { 'Enabled' }
}

function Get-LlmnrExitCode {
    param([string[]]$State)
    if ($State -contains 'Unknown') { 3 }
    elseif ($State -contains 'Enabled') { 1 }
    else { 0 }
}

# -ComputerName arrives as text from PDQ: "a,b" or an array
function Split-ComputerList {
    param([string[]]$Value)
    $Value | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } |
        Where-Object { $_ } | Sort-Object -Unique
}

if ($MyInvocation.InvocationName -eq '.') { return }

$ScriptVersion = '1.0.0'
$MailDebug = [bool]$PSBoundParameters['Debug']
$DebugPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'
trap { Write-Output "ERROR  $($_.Exception.Message)"; exit 2 }

# Runs here or on the remote computer. A missing key or value gives $null; a
# read that fails throws, so it is never taken for a result.
$Read = {
    $ErrorActionPreference = 'Stop'
    $Key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Policies\Microsoft\Windows NT\DNSClient')
    $Value = $null
    if ($Key) {
        $Value = $Key.GetValue('EnableMulticast')
        $Key.Close()
    }
    [pscustomobject]@{ Value = $Value }
}

function New-Result {
    param([string]$Computer, [string]$State, $Value, [string]$Problem)
    [pscustomobject]@{ Computer = $Computer; State = $State; Value = "$Value"; Error = $Problem }
}

$Computers = @(Split-ComputerList $ComputerName)
if ($PSBoundParameters.ContainsKey('ComputerName') -and -not $Computers.Count) {
    Write-Output 'ERROR  -ComputerName is empty, nothing was checked.'
    exit 2
}

$Lines = New-Object 'System.Collections.Generic.List[string]'
function Add-Line {
    param([string]$Text)
    $Lines.Add($Text)
}
Add-Line "=== Test-Llmnr $ScriptVersion"

$Results = @()
if (-not $Computers.Count) {
    try {
        $Value = (& $Read).Value
        $Results = @(New-Result $env:COMPUTERNAME (Get-LlmnrState $Value) $Value '')
        $Shown = if ($null -eq $Value) { 'not set' } else { $Value }
        Add-Line "LLMNR: $($Results[0].State) (EnableMulticast = $Shown)"
    }
    catch {
        $Results = @(New-Result $env:COMPUTERNAME 'Unknown' $null $_.Exception.Message)
        Add-Line "ERROR  LLMNR could not be checked: $($_.Exception.Message)"
    }
}
else {
    $Invoke = @{ ComputerName = $Computers; ScriptBlock = $Read; ErrorAction = 'SilentlyContinue'; ErrorVariable = 'RemoteErrors' }
    if ($Credential) { $Invoke['Credential'] = $Credential }
    $RemoteErrors = @()
    $Output = @(Invoke-Command @Invoke)

    # Errors per computer (connection refused, access denied, ...)
    $Failed = @{}
    foreach ($E in $RemoteErrors) {
        $Name = if ($E.TargetObject -is [string]) { $E.TargetObject } elseif ($E.OriginInfo) { $E.OriginInfo.PSComputerName } else { '' }
        # WinRM messages are long: keep the first sentence only
        $Message = "$($E.Exception.Message)" -replace '^Connecting to remote server \S+ failed with the following error message : ', ''
        $Message = (($Message -split '(?<=\.)\s+')[0]).Trim()
        if ($Name) { $Failed[$Name] = $Message } else { Add-Line "ERROR  $Message" }
    }

    $Results = @(foreach ($Computer in $Computers) {
            $Answer = $Output | Where-Object { $_.PSComputerName -eq $Computer } | Select-Object -First 1
            if ($Answer) { New-Result $Computer (Get-LlmnrState $Answer.Value) $Answer.Value '' }
            else {
                $Problem = if ($Failed[$Computer]) { $Failed[$Computer] } else { 'no result' }
                New-Result $Computer 'Unknown' $null $Problem
            }
        })

    Add-Line ('{0,-30}{1,-10}{2}' -f 'Computer', 'LLMNR', 'Problem')
    foreach ($R in $Results) { Add-Line ('{0,-30}{1,-10}{2}' -f $R.Computer, $R.State, $R.Error).TrimEnd() }
    $Count = @{}
    foreach ($State in 'Disabled', 'Enabled', 'Unknown') { $Count[$State] = @($Results | Where-Object { $_.State -eq $State }).Count }
    Add-Line "Disabled: $($Count.Disabled), enabled: $($Count.Enabled), not checked: $($Count.Unknown)"
}

$ExitCode = Get-LlmnrExitCode -State $Results.State
Write-Output $Lines

if ($Computers.Count -and -not $CsvPath) {
    $CsvPath = Join-Path $env:ProgramData ('LlmnrCheck\LlmnrCheck_{0:yyyyMMdd_HHmmss}.csv' -f (Get-Date))
}
if ($CsvPath) {
    try {
        $Folder = Split-Path -Parent $CsvPath
        if ($Folder -and -not (Test-Path -LiteralPath $Folder)) { New-Item -ItemType Directory -Path $Folder -Force | Out-Null }
        $Results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8
        Write-Output "CSV: $CsvPath"
        $global:PortalReportFiles += @($CsvPath)
    }
    catch {
        Write-Output "ERROR  The CSV file could not be written: $($_.Exception.Message)"
        $Lines.Add('ERROR  The CSV file could not be written.')
        $ExitCode = [Math]::Max($ExitCode, 2)
    }
}

if ($MailDebug) {
    $Helper = @("$PSScriptRoot\..\Common\Send-DebugMail.ps1", "$PSScriptRoot\Common\Send-DebugMail.ps1") |
        Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($Helper) {
        . $Helper
        # Every computer named here must be masked, also by its short name
        $Known = @{}
        foreach ($Computer in $Computers) {
            $Known[$Computer] = 'computer'
            if ($Computer -notmatch '^[\d.]+$|:') { $Known[$Computer.Split('.')[0]] = 'computer' }
        }
        if ($Credential) { $Known[$Credential.UserName.Split('\')[-1]] = 'user' }
        Write-Output (Send-MaskedReportMail -SettingsFile (Join-Path $PSScriptRoot 'Test-Llmnr.settings.psd1') `
                -Subject "Test-Llmnr $ScriptVersion debug" -Lines ($Lines + "Exit code: $ExitCode") -Known $Known `
                -MailTo $MailTo -MailFrom $MailFrom -SmtpServer $SmtpServer)
    }
    else { Write-Output 'WARN  Debug mail NOT sent: Common\Send-DebugMail.ps1 is missing.' }
}

exit $ExitCode
