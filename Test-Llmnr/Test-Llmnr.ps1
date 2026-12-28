<#
.SYNOPSIS
    Test-Llmnr.ps1 1.2.0 - checks that LLMNR, mDNS and NetBIOS name
    resolution are disabled, and with -Disable turns them off.
    WITHOUT -Disable IT CHANGES NO SETTINGS.

.DESCRIPTION
    Each of the three lets another computer answer a name query:

      LLMNR    disabled only when EnableMulticast is the DWORD 0 under
               HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient
               (Group Policy "Turn off multicast name resolution").
      mDNS     disabled only when EnableMDNS is the DWORD 0 under
               HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters.
      NetBIOS  disabled only when every IP-enabled network adapter has
               "Disable NetBIOS over TCP/IP" (option 2). The default (0,
               "from DHCP") counts as enabled.

    A missing value counts as enabled. Only adapters that are IP-enabled at
    the time of the run are checked.

    Without -ComputerName this computer is checked (PDQ Deploy). With it, the
    same settings are read on each computer over PowerShell remoting and written to
    a CSV file. Windows PowerShell 5.1.

    Exit code (with several computers the highest wins):
      0 = all three disabled
      1 = at least one enabled
      2 = script error
      3 = a computer could not be checked

.PARAMETER Disable
    Turns off whatever is still on (needs an elevated prompt): writes the two
    registry values, and sets "Disable NetBIOS over TCP/IP" on every
    IP-enabled adapter. mDNS needs a restart. Group Policy, where set, wins
    over the local LLMNR value. -WhatIf shows what would happen.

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
    .\Test-Llmnr.ps1 -Disable -WhatIf

.EXAMPLE
    .\Test-Llmnr.ps1 -ComputerName (Get-Content .\pcs.txt)
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$Disable,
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

# A registry value turns the protocol off only as the DWORD 0
function Get-RegistryState {
    param($Value)
    if ($Value -is [int] -and $Value -eq 0) { 'Disabled' } else { 'Enabled' }
}

# One NetBIOS option per IP-enabled adapter; only 2 is off
function Get-NetbiosState {
    param([object[]]$Option)
    if (-not $Option.Count) { 'Unknown' }
    elseif (@($Option | Where-Object { $_ -ne 2 }).Count) { 'Enabled' }
    else { 'Disabled' }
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

# Runs here or on the remote computer. With $Apply it first turns off what is
# still on. A missing key or value gives $null; a read that fails throws, so it
# is never taken for a result.
$Read = {
    param([bool]$Apply)
    $ErrorActionPreference = 'Stop'
    $DnsPolicy = 'SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
    $DnsCache = 'SYSTEM\CurrentControlSet\Services\Dnscache\Parameters'
    function Get-Value {
        param([string]$Path, [string]$Name)
        $Key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($Path)
        if ($Key) {
            $Key.GetValue($Name)
            $Key.Close()
        }
    }
    function Get-Adapters { Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' }

    $Changes = @()
    $Problems = @()
    if ($Apply) {
        foreach ($Setting in @(
                @{ Protocol = 'LLMNR'; Path = $DnsPolicy; Name = 'EnableMulticast' },
                @{ Protocol = 'mDNS'; Path = $DnsCache; Name = 'EnableMDNS' })) {
            $Old = Get-Value $Setting.Path $Setting.Name
            if ($Old -is [int] -and $Old -eq 0) { continue }
            try {
                $Key = "HKLM:\$($Setting.Path)"
                if (-not (Test-Path -LiteralPath $Key)) { New-Item -Path $Key -Force | Out-Null }
                New-ItemProperty -LiteralPath $Key -Name $Setting.Name -Value 0 -PropertyType DWord -Force | Out-Null
                $Changes += "$($Setting.Protocol): set $($Setting.Name) = 0$(if ($Setting.Protocol -eq 'mDNS') { ' (restart needed)' })"
            }
            catch { $Problems += "$($Setting.Protocol): $($_.Exception.Message)" }
        }
        foreach ($Adapter in @(Get-Adapters | Where-Object { $_.TcpipNetbiosOptions -ne 2 })) {
            try {
                # 0 = done, 1 = done after a restart, anything else = refused
                $Code = ($Adapter | Invoke-CimMethod -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [uint32]2 }).ReturnValue
                if ($Code -eq 0) { $Changes += 'NetBIOS: turned off on one adapter' }
                elseif ($Code -eq 1) { $Changes += 'NetBIOS: turned off on one adapter (restart needed)' }
                else { $Problems += "NetBIOS: Windows refused the change on one adapter (code $Code)" }
            }
            catch { $Problems += "NetBIOS: $($_.Exception.Message)" }
        }
    }

    [pscustomobject]@{
        Llmnr    = Get-Value $DnsPolicy 'EnableMulticast'
        Mdns     = Get-Value $DnsCache 'EnableMDNS'
        Netbios  = @(Get-Adapters | ForEach-Object { $_.TcpipNetbiosOptions })
        Changes  = $Changes
        Problems = $Problems
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }

$ScriptVersion = '1.2.0'
$MailDebug = [bool]$PSBoundParameters['Debug']
$DebugPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'
trap { Write-Output "ERROR  $($_.Exception.Message)"; exit 2 }

# No answer: all three are unknown
function New-Result {
    param([string]$Computer, $Answer, [string]$Problem)
    $Result = [ordered]@{ Computer = $Computer; LLMNR = 'Unknown'; mDNS = 'Unknown'; NetBIOS = 'Unknown'
        EnableMulticast = ''; EnableMDNS = ''; NetbiosOptions = ''; Changes = ''; Error = $Problem }
    if ($Answer) {
        $Result.LLMNR = Get-RegistryState $Answer.Llmnr
        $Result.mDNS = Get-RegistryState $Answer.Mdns
        $Result.NetBIOS = Get-NetbiosState $Answer.Netbios
        $Result.EnableMulticast = "$($Answer.Llmnr)"
        $Result.EnableMDNS = "$($Answer.Mdns)"
        $Result.NetbiosOptions = "$($Answer.Netbios)"
        $Result.Changes = @($Answer.Changes | Where-Object { $_ }) -join '; '
        $Result.Error = @(@($Problem) + @($Answer.Problems) | Where-Object { $_ }) -join '; '
    }
    [pscustomobject]$Result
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

$Apply = $false
if ($Disable) {
    $Target = if ($Computers.Count) { $Computers -join ', ' } else { 'this computer' }
    $Apply = $PSCmdlet.ShouldProcess($Target, 'Disable LLMNR, mDNS and NetBIOS over TCP/IP')
    if ($Apply -and -not $Computers.Count) {
        $Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        if (-not ([Security.Principal.WindowsPrincipal]$Identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            Write-Output 'ERROR  -Disable needs an elevated prompt (Run as administrator). Nothing was changed.'
            exit 2
        }
    }
}

# -WhatIf is decided above; else loading the CIM module prints what-if noise
$WhatIfPreference = $false

$ProblemCount = 0
$Results = @()
if (-not $Computers.Count) {
    try {
        $Answer = & $Read $Apply
        $Results = @(New-Result $env:COMPUTERNAME $Answer '')
        $R = $Results[0]
        $Llmnr = if ($null -eq $Answer.Llmnr) { 'not set' } else { $Answer.Llmnr }
        $Mdns = if ($null -eq $Answer.Mdns) { 'not set' } else { $Answer.Mdns }
        $Off = @($Answer.Netbios | Where-Object { $_ -eq 2 }).Count
        Add-Line "LLMNR: $($R.LLMNR) (EnableMulticast = $Llmnr)"
        Add-Line "mDNS: $($R.mDNS) (EnableMDNS = $Mdns)"
        Add-Line "NetBIOS: $($R.NetBIOS) (off on $Off of $(@($Answer.Netbios).Count) adapter(s))"
        foreach ($Change in $Answer.Changes) { Add-Line "Changed: $Change" }
        foreach ($Failure in $Answer.Problems) { Add-Line "ERROR  Not changed: $Failure" }
        $ProblemCount = @($Answer.Problems).Count
    }
    catch {
        $Results = @(New-Result $env:COMPUTERNAME $null $_.Exception.Message)
        Add-Line "ERROR  Could not be checked: $($_.Exception.Message)"
    }
}
else {
    $Invoke = @{ ComputerName = $Computers; ScriptBlock = $Read; ArgumentList = $Apply; ErrorAction = 'SilentlyContinue'; ErrorVariable = 'RemoteErrors' }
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
            $Problem = if ($Answer) { '' } elseif ($Failed[$Computer]) { $Failed[$Computer] } else { 'no result' }
            New-Result $Computer $Answer $Problem
        })

    $Row = '{0,-30}{1,-10}{2,-10}{3,-10}{4}'
    Add-Line ($Row -f 'Computer', 'LLMNR', 'mDNS', 'NetBIOS', 'Problem')
    foreach ($R in $Results) { Add-Line ($Row -f $R.Computer, $R.LLMNR, $R.mDNS, $R.NetBIOS, $R.Error).TrimEnd() }
    foreach ($R in $Results | Where-Object { $_.Changes }) { Add-Line "$($R.Computer) changed: $($R.Changes)" }
    $ProblemCount = @($Output | ForEach-Object { $_.Problems }).Count
    foreach ($Protocol in 'LLMNR', 'mDNS', 'NetBIOS') {
        $Count = @{}
        foreach ($State in 'Disabled', 'Enabled', 'Unknown') { $Count[$State] = @($Results | Where-Object { $_.$Protocol -eq $State }).Count }
        Add-Line "${Protocol} - disabled: $($Count.Disabled), enabled: $($Count.Enabled), not checked: $($Count.Unknown)"
    }
}

$ExitCode = Get-LlmnrExitCode -State @($Results | ForEach-Object { $_.LLMNR; $_.mDNS; $_.NetBIOS })
# A change that failed is an error, even if Group Policy already covers it
if ($ProblemCount) { $ExitCode = [Math]::Max($ExitCode, 2) }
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
