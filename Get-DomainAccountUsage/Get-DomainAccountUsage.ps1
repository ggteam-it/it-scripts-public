<#
.SYNOPSIS
    Get-DomainAccountUsage.ps1 1.4.0 - finds every domain account that is used
    on the servers of an AD OU (services, IIS, scheduled tasks, COM+, Reporting
    Services) and shows when its password was last changed. READ ONLY: IT CHANGES NOTHING.

.DESCRIPTION
    The servers are read in parallel over PowerShell remoting (WinRM), the
    password dates come from Active Directory (pwdLastSet). The ActiveDirectory
    module is not needed. Windows PowerShell 5.1.

    Looked at on each server:
      Service        account of a Windows service
      AppPool        identity of an IIS application pool
      IIS ConnectAs  "Connect as" account of a site, application or virtual
                     directory
      IIS Anonymous  account for anonymous access
      Task           account of a scheduled task with a stored password
      COM+           identity of a COM+ application
      SSRS Execution execution account of Reporting Services / Power BI Report
                     Server (its service account is listed as Service)
      SSRS Database  Windows account it signs in to its database with
      SSRS FileShare file share account for subscriptions
      SSRS DataSource
                     Windows account saved in a data source: a shared one, or one
                     inside a report
      SSRS Subscription
                     account saved in a subscription: for its file share, or for
                     the query of a data-driven one
    For the last two the account that runs the script needs the Content Manager
    and System Administrator roles in Reporting Services (local admins have them
    by default). What its roles do not show is missing without a warning.

    Built-in and local accounts are left out, and so are tasks without a stored
    password: a password change does not affect them. An account name that the
    server cannot find (deleted, or no contact with its domain) is listed as
    "not found". Managed service accounts (gMSA) are only counted: AD changes
    their passwords itself.

    Exit code:
      0 = done
      2 = script error
      3 = a server or an account could not be (completely) checked

.PARAMETER ServerOU
    Distinguished name of an OU, in quotes. Its enabled computers are checked,
    those in the OUs under it too.

.PARAMETER ComputerName
    Servers, with or instead of -ServerOU: names separated by commas, or a text
    file with one name per line (# starts a comment).

.PARAMETER ExcludeServers
    Servers to leave out, same formats. The domain part is not needed.

.PARAMETER Credential
    Account for the servers and AD. Default: the current user.

.PARAMETER CsvPath
    CSV file, one row per place. Default
    %ProgramData%\DomainAccountUsage\DomainAccountUsage_<time>.csv

.PARAMETER MailTo
    Who gets the -Debug mail. Also -MailFrom and -SmtpServer; all three can be
    set in gab_scripts.settings.psd1 instead.

.EXAMPLE
    .\Get-DomainAccountUsage.ps1 -ServerOU 'OU=Servers,DC=contoso,DC=com'

.EXAMPLE
    .\Get-DomainAccountUsage.ps1 -ServerOU 'OU=Servers,DC=contoso,DC=com' -ExcludeServers .\old.txt

.EXAMPLE
    .\Get-DomainAccountUsage.ps1 -ComputerName WEB01,WEB02
#>
[CmdletBinding()]
param(
    [string[]]$ServerOU = @(),
    [string[]]$ComputerName = @(),
    [string[]]$ExcludeServers = @(),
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

# Each value is a name, a comma separated list, or a text file with one name
# per line. Blank lines, # comments and duplicates are dropped.
function Read-NameList {
    param([string[]]$Value)
    $Seen = @{}
    foreach ($V in $Value) {
        if (-not $V) { continue }
        $Names = if (Test-Path -LiteralPath $V -PathType Leaf) { Get-Content -LiteralPath $V } else { $V -split ',' }
        foreach ($N in $Names) {
            $N = "$N".Trim()
            if ($N -and -not $N.StartsWith('#') -and -not $Seen.ContainsKey($N)) { $Seen[$N] = $true; $N }
        }
    }
}

# DNS name of the domain an OU is in
function Get-OuDomain {
    param([string]$Ou)
    $Parts = @([regex]::Matches($Ou, '(?i)(?<=(^|,)\s*DC=)[^,]+') | ForEach-Object { $_.Value.Trim() })
    if (-not $Parts.Count) { throw "Not a distinguished name: '$Ou' (expected like 'OU=Servers,DC=contoso,DC=com', in quotes)" }
    return $Parts -join '.'
}

# One hashtable of the wanted properties (lower case names) per object found
function Search-Directory {
    param([string]$Path, [string]$Filter, [string[]]$Property, [pscredential]$Credential)
    $Arguments = @($Path)
    if ($Credential) { $Arguments += $Credential.UserName, $Credential.GetNetworkCredential().Password }
    $Root = New-Object DirectoryServices.DirectoryEntry -ArgumentList $Arguments
    $Searcher = New-Object DirectoryServices.DirectorySearcher($Root, $Filter, $Property)
    # Without paging AD stops at 1000 objects
    $Searcher.PageSize = 500
    try {
        $Found = $Searcher.FindAll()
        foreach ($R in $Found) {
            $Values = @{}
            foreach ($P in $Property) { $Values[$P] = if ($R.Properties[$P].Count) { "$($R.Properties[$P][0])" } }
            $Values
        }
    }
    finally { if ($Found) { $Found.Dispose() }; $Searcher.Dispose(); $Root.Dispose() }
}

# Names of the enabled computers in an OU and the OUs under it
function Get-OuComputer {
    param([string]$Ou, [pscredential]$Credential)
    # A / in the name of an OU has to be escaped in an LDAP path
    $Path = "LDAP://$(Get-OuDomain $Ou)/$($Ou -replace '(?<!\\)/', '\/')"
    # userAccountControl bit 2 = disabled
    Search-Directory -Path $Path -Filter '(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))' -Property 'dnshostname', 'name' -Credential $Credential |
        ForEach-Object { if ($_['dnshostname']) { $_['dnshostname'] } else { $_['name'] } }
}

# What AD says about one account. $Values is a result of Search-Directory.
function ConvertTo-AccountInfo {
    param([hashtable]$Values, [datetime]$Now = (Get-Date))
    $Info = [ordered]@{ Type = 'User'; PasswordLastSet = ''; AgeDays = $null; Enabled = ''; NeverExpires = ''; Note = '' }
    if (-not $Values) { $Info.Note = 'not found in AD'; return [pscustomobject]$Info }
    if ($Values['objectcategory'] -match '^CN=ms-DS-(Group-)?Managed-Service-Account,') {
        $Info.Type = 'gMSA'
        $Info.Note = 'managed account, AD changes the password itself'
    }
    elseif ($Values['objectcategory'] -match '^CN=Computer,') { $Info.Type = 'Computer' }
    $Flags = [int]$Values['useraccountcontrol']
    $Info.Enabled = if ($Flags -band 2) { 'No' } else { 'Yes' }
    $Info.NeverExpires = if ($Flags -band 0x10000) { 'Yes' } else { 'No' }
    if ($null -eq $Values['pwdlastset']) { $Info.Note = 'no right to read the password date' }
    elseif ([int64]$Values['pwdlastset'] -eq 0) { $Info.Note = 'no date: never set, or must be changed at next logon' }
    else {
        $Set = [datetime]::FromFileTime([int64]$Values['pwdlastset'])
        $Info.PasswordLastSet = $Set.ToString('yyyy-MM-dd HH:mm')
        $Info.AgeDays = [int][Math]::Floor(($Now - $Set).TotalDays)
    }
    [pscustomobject]$Info
}

# Looks an account (DOMAIN\name and SID) up in its own domain
function Get-AccountInfo {
    param([string]$Account, [string]$Sid, [pscredential]$Credential)
    $Values = Search-Directory -Path "LDAP://$(($Account -split '\\')[0])" -Filter "(objectSid=$Sid)" `
        -Property 'pwdlastset', 'useraccountcontrol', 'objectcategory' -Credential $Credential | Select-Object -First 1
    ConvertTo-AccountInfo -Values $Values
}

# WinRM messages are long: keep the sentence that says what is wrong
function Get-ShortMessage {
    param([string]$Text)
    $Text = $Text -replace '\s+', ' ' -replace '^Connecting to remote server \S+ failed with the following error message : ', ''
    $Text = $Text -replace '^WinRM cannot process the request\. (?=\S)', ''
    return (($Text -split '(?<=\.)\s+')[0]).Trim()
}

# Runs on the server. Returns flat objects: one per place where a domain
# account is used, one 'Problem' per part that could not be read, and a last
# 'Done' (without it the server counts as not checked).
$Scan = {
    param([string]$IisConfig)
    $ErrorActionPreference = 'Stop'
    $Cache = @{}
    $Unread = @{}
    function New-Row($Kind, $Item, $State, $Account, $Sid, $Note) {
        [pscustomobject]@{ Kind = $Kind; Item = "$Item"; State = "$State"; Account = "$Account"; Sid = "$Sid"; Note = "$Note" }
    }
    # Account and Sid of a domain account; Sid is empty when it is not found.
    # Nothing for a local or built-in account.
    function Resolve-Name([string]$Name) {
        $Name = $Name.Trim()
        if (-not $Name -or $Name.StartsWith('.\') -or $Name -like "$env:COMPUTERNAME\*") { return }
        if ($Name -match '^(NT AUTHORITY|NT SERVICE|IIS APPPOOL|BUILTIN)\\') { return }
        if ($Name -match '^(LocalSystem|SYSTEM|Local ?Service|Network ?Service|IUSR|Interactive( User)?)$') { return }
        if (-not $Cache.ContainsKey($Name)) {
            $Cache[$Name] = try {
                $SidObject = if ($Name -match '^S-1-') { New-Object Security.Principal.SecurityIdentifier($Name) }
                else { (New-Object Security.Principal.NTAccount($Name)).Translate([Security.Principal.SecurityIdentifier]) }
                # Only S-1-5-21 is an account somebody made; a local one
                # translates back to COMPUTER\name
                if ($SidObject.Value -like 'S-1-5-21-*') {
                    $Full = $SidObject.Translate([Security.Principal.NTAccount]).Value
                    if ($Full -notlike "$env:COMPUTERNAME\*") { @{ Account = $Full; Sid = $SidObject.Value } }
                }
            }
            catch { @{ Account = $Name; Sid = '' } }
        }
        $Cache[$Name]
    }
    function Add-Place($Kind, $Item, $State, $Name, $Note) {
        $Who = Resolve-Name "$Name"
        if ($Who) { New-Row $Kind $Item $State $Who.Account $Who.Sid $Note }
    }

    # Reporting Services: accounts saved in its data sources and subscriptions
    function Add-Unread($Part, $Path, $Message) {
        if (-not $Unread.ContainsKey($Part)) { $Unread[$Part] = @{ Count = 0; Path = $Path; Message = $Message } }
        $Unread[$Part].Count++
    }
    # $Definition can also be a reference to a shared data source, which is listed itself
    function Add-DataSource($Kind, $Item, $Definition) {
        if ("$($Definition.CredentialRetrieval)" -ne 'Store') { return }
        # Without WindowsCredentials it is a login of the database
        if (-not $Definition.WindowsCredentials -and "$($Definition.UserName)" -notlike '*\*') { return }
        if (-not $Definition.UserName) { Add-Unread 'data sources' $Item 'the saved account is not shown'; return }
        Add-Place $Kind $Item $(if ($Definition.Enabled -eq $false) { 'Disabled' }) $Definition.UserName ''
    }
    function Add-FileShare($Item, $Delivery) {
        if ($Delivery.Extension -ne 'Report Server FileShare') { return }
        $Value = @{}
        foreach ($P in $Delivery.ParameterValues) { if ($P.Name) { $Value[$P.Name] = "$($P.Value)" } }
        if ($Value['USERNAME']) { Add-Place 'SSRS Subscription' $Item '' $Value['USERNAME'] '' }
        # Otherwise it uses the file share account of the server
        elseif ($Value['DEFAULTCREDENTIALS'] -ne 'True') { Add-Unread 'subscriptions' $Item 'the account for the file share is not shown, or comes from its query' }
    }
    function Connect-ReportServer($Setting) {
        $Reserved = Invoke-CimMethod -InputObject $Setting -MethodName ListReservedUrls
        $Urls = @(for ($i = 0; $i -lt @($Reserved.Application).Count; $i++) {
                if (@($Reserved.Application)[$i] -eq 'ReportServerWebService') { @($Reserved.UrlString)[$i] -replace '://[+*]', '://localhost' }
            })
        if ([int]$Setting.SecureConnectionLevel -gt 0) { $Urls = @($Urls | Where-Object { $_ -like 'https:*' }) }
        # http: first, it needs no certificate
        $Urls = @($Urls | Sort-Object { $_ -like 'https:*' }, { $_ -notlike '*://localhost*' } | Select-Object -Unique)
        if (-not $Urls.Count) { throw 'no URL of the web service found' }
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $Message = ''
        foreach ($Url in $Urls) {
            $Url = "$($Url.TrimEnd('/'))/$($Setting.VirtualDirectoryReportServer)/ReportService2010.asmx"
            # The certificate is not made out to localhost
            if ($Url -like 'https://localhost*') {
                if (-not ('LocalhostCertificate' -as [type])) {
                    Add-Type -TypeDefinition @'
public static class LocalhostCertificate {
    public static void Accept() {
        System.Net.ServicePointManager.ServerCertificateValidationCallback = (sender, cert, chain, errors) => {
            var request = sender as System.Net.HttpWebRequest;
            return errors == System.Net.Security.SslPolicyErrors.None || (request != null && request.RequestUri.IsLoopback);
        };
    }
}
'@
                }
                [LocalhostCertificate]::Accept()
            }
            try {
                $Service = New-WebServiceProxy -Uri "${Url}?wsdl" -UseDefaultCredential
                $Service.Url = $Url
                $Service.Timeout = 600000
                return $Service
            }
            catch { if (-not $Message) { $Message = $_.Exception.GetBaseException().Message } }
        }
        throw $Message
    }
    function Read-ReportServer($Service) {
        if (-not @($Service.GetPermissions('/')).Count) { throw 'no rights on the report folders' }
        foreach ($I in $Service.ListChildren('/', $true)) {
            try {
                if ($I.TypeName -eq 'DataSource') { Add-DataSource 'SSRS DataSource' $I.Path $Service.GetDataSourceContents($I.Path) }
                elseif ($I.TypeName -eq 'Report') {
                    foreach ($D in $Service.GetItemDataSources($I.Path)) { Add-DataSource 'SSRS DataSource' "$($I.Path) ($($D.Name))" $D.Item }
                }
                elseif ($I.TypeName -eq 'PowerBIReport') { Add-Unread 'Power BI reports' $I.Path 'this script does not read their data sources' }
            }
            catch { Add-Unread 'data sources' $I.Path $_.Exception.GetBaseException().Message }
        }
        try { $Subscriptions = @($Service.ListSubscriptions('/')) }
        catch {
            # Express edition
            if ("$_" -match 'rsOperationNotSupported') { return }
            throw
        }
        foreach ($S in $Subscriptions | Where-Object { $_ }) {
            $Item = "$($S.Path) (subscription: $($S.Description))"
            try {
                $Delivery = $S.DeliverySettings
                if ($S.IsDataDriven) {
                    $Delivery = $Plan = $Text = $Active = $Status = $Type = $Match = $Values = $null
                    [void]$Service.GetDataDrivenSubscriptionProperties($S.SubscriptionID, [ref]$Delivery, [ref]$Plan, [ref]$Text, [ref]$Active, [ref]$Status, [ref]$Type, [ref]$Match, [ref]$Values)
                    Add-DataSource 'SSRS Subscription' "$Item (query)" $Plan.Item
                }
                Add-FileShare $Item $Delivery
            }
            catch { Add-Unread 'subscriptions' $Item $_.Exception.GetBaseException().Message }
        }
    }

    try {
        $Services = @(Get-CimInstance -ClassName Win32_Service)
        foreach ($S in $Services) { Add-Place 'Service' $S.Name $S.State $S.StartName '' }
    }
    catch { New-Row 'Problem' 'services' '' '' '' $_.Exception.Message }

    # Read from the file: works without the WebAdministration module
    try {
        if (-not $IisConfig) {
            # A 32-bit PowerShell sees another System32
            $System = if (Test-Path "$env:windir\Sysnative") { 'Sysnative' } else { 'System32' }
            $IisConfig = "$env:windir\$System\inetsrv\config"
        }
        if (Test-Path -LiteralPath "$IisConfig\applicationHost.config") {
            $Redirect = "$IisConfig\redirection.config"
            if ((Test-Path -LiteralPath $Redirect) -and
                ([xml](Get-Content -LiteralPath $Redirect -Raw)).SelectSingleNode("//configurationRedirection[@enabled='true']")) {
                throw 'IIS uses a shared configuration, which is not read'
            }
            $Xml = [xml](Get-Content -LiteralPath "$IisConfig\applicationHost.config" -Raw)
            $Default = $Xml.SelectSingleNode('//applicationPools/applicationPoolDefaults/processModel')
            foreach ($Pool in $Xml.SelectNodes('//applicationPools/add')) {
                $Model = $Pool.SelectSingleNode('processModel')
                $Value = @{}
                foreach ($Name in 'identityType', 'userName') {
                    $Value[$Name] = if ($Model -and $Model.HasAttribute($Name)) { $Model.GetAttribute($Name) }
                    elseif ($Default) { $Default.GetAttribute($Name) }
                }
                if ($Value.identityType -eq 'SpecificUser') { Add-Place 'AppPool' $Pool.GetAttribute('name') '' $Value.userName '' }
            }
            foreach ($Node in $Xml.SelectNodes('//virtualDirectory[@userName] | //virtualDirectoryDefaults[@userName]')) {
                $Site = $Node.SelectSingleNode('ancestor::site')
                $App = $Node.SelectSingleNode('ancestor::application')
                $Item = if ($Site -and $App) { $Site.GetAttribute('name') + $App.GetAttribute('path').TrimEnd('/') + $Node.GetAttribute('path') }
                else { '(default for virtual directories)' }
                Add-Place 'IIS ConnectAs' $Item '' $Node.GetAttribute('userName') ''
            }
            foreach ($Node in $Xml.SelectNodes('//anonymousAuthentication[@userName]')) {
                $Location = $Node.SelectSingleNode('ancestor::location')
                $Item = if ($Location -and $Location.GetAttribute('path')) { $Location.GetAttribute('path') } else { '(whole server)' }
                Add-Place 'IIS Anonymous' $Item '' $Node.GetAttribute('userName') ''
            }
        }
    }
    catch { New-Row 'Problem' 'IIS' '' '' '' $_.Exception.Message }

    try {
        foreach ($T in Get-ScheduledTask) {
            # Without a stored password a password change does not matter
            if ("$($T.Principal.LogonType)" -notin 'Password', 'InteractiveOrPassword') { continue }
            $User = "$($T.Principal.UserId)"
            if (-not $User -or $User -match '^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|S-1-5-(18|19|20))$') { continue }
            # The task XML usually holds the SID, which cannot be confused with
            # a local account of the same name (Principal.UserId often has no domain)
            try {
                $FromXml = "$(([xml](Export-ScheduledTask -TaskName $T.TaskName -TaskPath $T.TaskPath)).Task.Principals.Principal.UserId)"
                if ($FromXml) { $User = $FromXml }
            }
            catch { }
            Add-Place 'Task' "$($T.TaskPath)$($T.TaskName)" $T.State $User ''
        }
    }
    catch { New-Row 'Problem' 'scheduled tasks' '' '' '' $_.Exception.Message }

    try {
        $Applications = (New-Object -ComObject COMAdmin.COMAdminCatalog).GetCollection('Applications')
        $Applications.Populate()
        foreach ($A in $Applications) { Add-Place 'COM+' $A.Name '' $A.Value('Identity') '' }
    }
    catch { New-Row 'Problem' 'COM+' '' '' '' $_.Exception.Message }

    # Only with its service: an uninstalled version can leave its WMI part behind
    if (@($Services | Where-Object { $_.Name -match '^(SQLServerReportingServices|PowerBIReportServer|ReportServer(\$.+)?)$' }).Count) {
        try {
            $Root = 'root\Microsoft\SqlServer\ReportServer'
            $Known = @{}
            foreach ($Instance in Get-CimInstance -Namespace $Root -ClassName __NAMESPACE | Where-Object { $_.Name -like 'RS_*' }) {
                foreach ($Version in Get-CimInstance -Namespace "$Root\$($Instance.Name)" -ClassName __NAMESPACE | Where-Object { $_.Name -match '^v\d+$' }) {
                    foreach ($R in Get-CimInstance -Namespace "$Root\$($Instance.Name)\$($Version.Name)\Admin" -ClassName MSReportServer_ConfigurationSetting) {
                        if ($Known.ContainsKey($R.InstanceName)) { continue }
                        $Known[$R.InstanceName] = $true
                        Add-Place 'SSRS Execution' $R.InstanceName '' $R.UnattendedExecutionAccount ''
                        # 0 = Windows account, 1 = SQL login, 2 = the service account
                        if ("$($R.DatabaseLogonType)" -eq '0') { Add-Place 'SSRS Database' $R.InstanceName '' $R.DatabaseLogonAccount '' }
                        # Not in every version
                        Add-Place 'SSRS FileShare' $R.InstanceName '' $R.FileShareAccount ''
                        try { Read-ReportServer (Connect-ReportServer $R) }
                        catch { New-Row 'Problem' 'Reporting Services data sources and subscriptions' '' '' '' $_.Exception.GetBaseException().Message }
                    }
                }
            }
            if (-not $Known.Count) { throw 'the service exists, but WMI shows no instance' }
        }
        catch { New-Row 'Problem' 'Reporting Services' '' '' '' $_.Exception.Message }
        # State: the path, to mask it in the -Debug mail
        foreach ($Part in $Unread.Keys) {
            $U = $Unread[$Part]
            New-Row 'Problem' "$($U.Count) of the Reporting Services $Part" $U.Path '' '' "$($U.Path): $($U.Message)"
        }
    }

    New-Row 'Done' '' '' '' '' ''
}

if ($MyInvocation.InvocationName -eq '.') { return }

$ScriptVersion = '1.4.0'
$MailDebug = [bool]$PSBoundParameters['Debug']
$DebugPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'
trap { Write-Output "ERROR  $($_.Exception.Message)"; exit 2 }

$Lines = New-Object 'System.Collections.Generic.List[string]'
function Add-Line {
    param([string]$Text)
    $Lines.Add($Text)
    Write-Host $Text
}
Add-Line "=== Get-DomainAccountUsage $ScriptVersion (read only)"

# Servers
$Names = @(Read-NameList $ComputerName) + @(foreach ($Ou in $ServerOU) { if ($Ou) { Get-OuComputer -Ou $Ou -Credential $Credential } })
$Excluded = @(Read-NameList $ExcludeServers)
$Skipped = @{}
$Seen = @{}
$Servers = @(foreach ($Name in $Names) {
        if ($Seen.ContainsKey($Name)) { continue }
        $Seen[$Name] = $true
        $Hit = @($Excluded | Where-Object { $_.Split('.')[0] -eq $Name.Split('.')[0] })
        if ($Hit.Count) { foreach ($H in $Hit) { $Skipped[$H] = $true } } else { $Name }
    })
if ($Skipped.Count) { Add-Line "Left out (-ExcludeServers): $(($Skipped.Keys | Sort-Object) -join ', ')" }
foreach ($E in $Excluded | Where-Object { -not $Skipped.ContainsKey($_) }) { Add-Line "WARN   -ExcludeServers: '$E' matches none of the servers" }
if (-not $Servers.Count) { throw 'No server to check: give -ServerOU or -ComputerName.' }

# Scan
Add-Line "Checking $($Servers.Count) server(s)..."
$Invoke = @{ ComputerName = $Servers; ScriptBlock = $Scan; ErrorAction = 'SilentlyContinue'; ErrorVariable = 'RemoteErrors' }
if ($Credential) { $Invoke['Credential'] = $Credential }
$RemoteErrors = @()
$ByServer = @{}
foreach ($Row in @(Invoke-Command @Invoke)) {
    if (-not $ByServer.ContainsKey($Row.PSComputerName)) { $ByServer[$Row.PSComputerName] = New-Object Collections.ArrayList }
    [void]$ByServer[$Row.PSComputerName].Add($Row)
}
$Failed = @{}
foreach ($E in $RemoteErrors) {
    $Name = if ($E.TargetObject -is [string]) { $E.TargetObject } elseif ($E.OriginInfo) { $E.OriginInfo.PSComputerName } else { '' }
    if ($Name -and -not $Failed.ContainsKey($Name)) { $Failed[$Name] = Get-ShortMessage "$($E.Exception.Message)" }
}
$Places = @()
$Problems = @()
$ProblemPaths = @()
foreach ($Server in $Servers) {
    $Rows = @($ByServer[$Server])
    if (@($Rows | Where-Object { $_.Kind -eq 'Done' }).Count -eq 0) {
        $Problems += "${Server}: NOT CHECKED - $(if ($Failed[$Server]) { $Failed[$Server] } else { 'no result' })"
    }
    foreach ($Row in $Rows | Where-Object { $_ -and $_.Kind -ne 'Done' }) {
        if ($Row.Kind -eq 'Problem') {
            $Problems += "${Server}: cannot read $($Row.Item) - $(Get-ShortMessage $Row.Note)"
            if ($Row.State) { $ProblemPaths += $Row.State }
        }
        else { $Places += $Row | Select-Object @{ n = 'Server'; e = { $Server } }, Kind, Item, State, Account, Sid, Note }
    }
}

# Accounts
$Accounts = @(foreach ($Group in $Places | Group-Object { if ($_.Sid) { $_.Sid } else { $_.Account } }) {
        $First = $Group.Group[0]
        if ($First.Sid) {
            try { $Info = Get-AccountInfo -Account $First.Account -Sid $First.Sid -Credential $Credential }
            catch {
                $Info = ConvertTo-AccountInfo
                $Info.Note = 'AD could not be asked'
                $Problems += "$($First.Account): AD could not be asked - $($_.Exception.GetBaseException().Message)"
            }
        }
        else { $Info = ConvertTo-AccountInfo; $Info.Note = 'not found: deleted, or no contact with its domain' }
        [pscustomobject]@{ Account = $First.Account; Info = $Info; Places = @($Group.Group | Sort-Object Server, Kind, Item)
            Servers = @($Group.Group | Select-Object -ExpandProperty Server -Unique).Count }
    })
# AD changes the password of a managed service account itself
$Managed = @($Accounts | Where-Object { $_.Info.Type -eq 'gMSA' })
$Accounts = @($Accounts | Where-Object { $_.Info.Type -ne 'gMSA' })
$Places = @($Accounts | ForEach-Object { $_.Places })
# Oldest password first, accounts without a date at the end
$Accounts = @($Accounts | Sort-Object @{ e = { $null -eq $_.Info.AgeDays } }, @{ e = { $_.Info.AgeDays }; Descending = $true }, Account)

$Width = [Math]::Max(10, [int]($Accounts | ForEach-Object { $_.Account.Length } | Measure-Object -Maximum).Maximum + 2)
$Row = "{0,-$Width}{1,-18}{2,6}  {3,-9}{4,-14}{5,7}{6,8}  {7}"
Add-Line ''
if ($Accounts.Count) { Add-Line ($Row -f 'Account', 'Password changed', 'Days', 'Enabled', 'Never expires', 'Places', 'Servers', 'Note').TrimEnd() }
else { Add-Line 'No domain account found.' }
foreach ($A in $Accounts) {
    $Date = if ($A.Info.PasswordLastSet) { $A.Info.PasswordLastSet } else { '-' }
    Add-Line ($Row -f $A.Account, $Date, $A.Info.AgeDays, $A.Info.Enabled, $A.Info.NeverExpires, $A.Places.Count, $A.Servers, $A.Info.Note).TrimEnd()
}

$ServerWidth = [int]($Servers | Measure-Object -Property Length -Maximum).Maximum + 2
foreach ($A in $Accounts) {
    Add-Line ''
    Add-Line "##### $($A.Account)"
    foreach ($P in $A.Places) {
        $Extra = @($P.State, $P.Note | Where-Object { $_ }) -join ', '
        Add-Line ("  {0,-$ServerWidth}{1,-19}{2}{3}" -f $P.Server, $P.Kind, $P.Item, $(if ($Extra) { "  ($Extra)" }))
    }
}
if ($Problems.Count) {
    Add-Line ''
    Add-Line 'Not (completely) checked - an account can be in use there too:'
    foreach ($P in $Problems) { Add-Line "WARN   $P" }
}
Add-Line ''
if ($Managed.Count) { Add-Line "$($Managed.Count) managed service account(s) (gMSA) left out: AD changes their passwords itself." }
Add-Line "$($Accounts.Count) account(s) in $($Places.Count) place(s) on $($Servers.Count) server(s), $($Problems.Count) problem(s)."
$ExitCode = if ($Problems.Count) { 3 } else { 0 }

# CSV: one row per place
if (-not $CsvPath) { $CsvPath = Join-Path $env:ProgramData ('DomainAccountUsage\DomainAccountUsage_{0:yyyyMMdd_HHmmss}.csv' -f (Get-Date)) }
if ($Places.Count) {
    $Folder = Split-Path -Parent $CsvPath
    if ($Folder -and -not (Test-Path -LiteralPath $Folder)) { New-Item -ItemType Directory -Path $Folder -Force | Out-Null }
    $(foreach ($A in $Accounts) {
            foreach ($P in $A.Places) {
                [pscustomobject][ordered]@{
                    Account = $A.Account; PasswordLastSet = $A.Info.PasswordLastSet; AgeDays = $A.Info.AgeDays
                    Enabled = $A.Info.Enabled; NeverExpires = $A.Info.NeverExpires; Type = $A.Info.Type; AccountNote = $A.Info.Note
                    Server = $P.Server; Kind = $P.Kind; Item = $P.Item; State = $P.State; Note = $P.Note
                }
            }
        }) | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8
    Write-Host "CSV: $CsvPath"
    $global:PortalReportFiles += @($CsvPath)
}

if ($MailDebug) {
    $Helper = @("$PSScriptRoot\..\Common\Send-DebugMail.ps1", "$PSScriptRoot\Common\Send-DebugMail.ps1") |
        Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($Helper) {
        . $Helper
        # Every name in the report must be masked
        $Known = @{}
        foreach ($Path in @($Places | ForEach-Object { $_.Item }) + $ProblemPaths) { foreach ($Part in $Path -split '[\\/]') { if ($Part -and $Part -notin 'SSRS', 'PBIRS', 'MSSQLSERVER') { $Known[$Part] = 'item' } } }
        foreach ($Name in $Names + $Excluded) {
            $Known[$Name] = 'computer'
            if ($Name -notmatch '^[\d.]+$|:') { $Known[$Name.Split('.')[0]] = 'computer' }
        }
        foreach ($Name in @($Accounts | ForEach-Object { $_.Account }) + @(if ($Credential) { $Credential.UserName })) {
            $Domain, $User = if ($Name -match '\\') { $Name -split '\\', 2 } else { ($Name -split '@', 2)[1, 0] }
            if ($Domain) { $Known[$Domain] = 'domain' }
            if ($User) { $Known[$User] = 'user' }
        }
        Write-Host (Send-MaskedReportMail -SettingsFile (Join-Path $PSScriptRoot 'Get-DomainAccountUsage.settings.psd1') `
                -Subject "Get-DomainAccountUsage $ScriptVersion debug" -Lines ($Lines + "Exit code: $ExitCode") -Known $Known `
                -MailTo $MailTo -MailFrom $MailFrom -SmtpServer $SmtpServer)
    }
    else { Write-Host 'WARN   Debug mail NOT sent: Common\Send-DebugMail.ps1 is missing.' }
}

exit $ExitCode
