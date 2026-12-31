# Checks for Get-DomainAccountUsage.ps1. Reads this computer only; no domain, no
# network. Run: powershell -File .\tests\Test-Get-DomainAccountUsage.ps1
$ErrorActionPreference = 'Stop'
$Script = Join-Path $PSScriptRoot '..\Get-DomainAccountUsage\Get-DomainAccountUsage.ps1'
. $Script

$script:Failed = 0
function Assert {
    param([string]$Name, [bool]$Condition)
    if ($Condition) { Write-Host "ok    $Name" }
    else { Write-Host "FAIL  $Name"; $script:Failed++ }
}

$Temp = Join-Path ([IO.Path]::GetTempPath()) "DomainAccountUsage_$([guid]::NewGuid())"
New-Item -ItemType Directory -Path $Temp | Out-Null
$RealName = $env:COMPUTERNAME
try {
    # Names
    Set-Content -LiteralPath "$Temp\list.txt" -Value 'SRV1', '# comment', '', ' SRV2 ', 'srv1'
    Assert 'a file is read without comments and duplicates' ((@(Read-NameList "$Temp\list.txt") -join '|') -eq 'SRV1|SRV2')
    Assert 'a comma list is split' ((@(Read-NameList 'a, b') -join '|') -eq 'a|b')
    Assert 'domain of an OU' ((Get-OuDomain 'OU=Servers,DC=contoso,DC=com') -eq 'contoso.com')

    # AD values
    $Now = Get-Date '2026-12-30 12:00'
    $Set = $Now.AddDays(-100).AddHours(-1)
    $Info = ConvertTo-AccountInfo -Now $Now -Values @{ pwdlastset = "$($Set.ToFileTime())"; useraccountcontrol = '66048'; objectcategory = 'CN=Person,CN=Schema' }
    Assert 'password date and age' ($Info.PasswordLastSet -eq $Set.ToString('yyyy-MM-dd HH:mm') -and $Info.AgeDays -eq 100)
    Assert 'enabled, password never expires' ($Info.Enabled -eq 'Yes' -and $Info.NeverExpires -eq 'Yes' -and $Info.Type -eq 'User')
    $Info = ConvertTo-AccountInfo -Values @{ pwdlastset = '0'; useraccountcontrol = '514'; objectcategory = 'CN=Person,CN=Schema' }
    Assert 'date 0 is not shown as 1601' ($Info.PasswordLastSet -eq '' -and $null -eq $Info.AgeDays -and $Info.Note -like 'no date*')
    Assert 'disabled account' ($Info.Enabled -eq 'No')
    $Info = ConvertTo-AccountInfo -Values @{ pwdlastset = "$($Set.ToFileTime())"; useraccountcontrol = '4096'; objectcategory = 'CN=ms-DS-Group-Managed-Service-Account,CN=Schema' }
    Assert 'gMSA is recognised' ($Info.Type -eq 'gMSA')
    Assert 'account not in AD' ((ConvertTo-AccountInfo).Note -eq 'not found in AD')

    # WinRM messages
    Assert 'Kerberos message keeps the cause' ((Get-ShortMessage 'Connecting to remote server a.b failed with the following error message : WinRM cannot process the request. The following error occurred while using Kerberos authentication: Cannot find the computer a. Verify that') -like '*Cannot find the computer a.')

    # Scan of this computer. With another computer name its local accounts look
    # like domain accounts, so finding and leaving out can both be checked.
    $User = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $Config = "<configuration><system.applicationHost><applicationPools>
        <add name='Own'><processModel identityType='SpecificUser' userName='$User' /></add>
        <add name='Inherits' />
        <add name='BuiltIn'><processModel identityType='ApplicationPoolIdentity' userName='$User' /></add>
        <add name='Deleted'><processModel identityType='SpecificUser' userName='NODOMAIN\gone' /></add>
        <applicationPoolDefaults><processModel identityType='SpecificUser' userName='$User' /></applicationPoolDefaults>
        </applicationPools><sites><site name='Web'><application path='/app'><virtualDirectory path='/files' userName='$User' /></application>
        <application path='/'><virtualDirectory path='/' /></application></site></sites></system.applicationHost>
        <system.webServer><security><authentication><anonymousAuthentication userName='IUSR' /></authentication></security></system.webServer>
        <location path='Web/pub'><system.webServer><security><authentication><anonymousAuthentication userName='$User' /></authentication></security></system.webServer></location>
        </configuration>"
    Set-Content -LiteralPath "$Temp\applicationHost.config" -Value $Config

    $Rows = @(& $Scan $Temp)
    Assert 'scan ends with Done' ($Rows[-1].Kind -eq 'Done')
    Assert 'local accounts are left out' (-not @($Rows | Where-Object { $_.Account -eq $User }).Count)
    foreach ($P in $Rows | Where-Object { $_.Kind -eq 'Problem' }) { Write-Host "note  $($P.Item): $($P.Note)" }

    $env:COMPUTERNAME = 'OTHER'
    $Rows = @(& $Scan $Temp)
    $Iis = @($Rows | Where-Object { $_.Kind -eq 'AppPool' -or $_.Kind -like 'IIS*' })
    Assert 'pool with an own account' (@($Iis | Where-Object { $_.Item -eq 'Own' -and $_.Account -eq $User -and $_.Sid }).Count -eq 1)
    Assert 'pool that inherits the default account' (@($Iis | Where-Object { $_.Item -eq 'Inherits' }).Count -eq 1)
    Assert 'pool with a built-in identity is left out' (-not @($Iis | Where-Object { $_.Item -eq 'BuiltIn' }).Count)
    Assert 'unknown account is listed without a SID' (@($Iis | Where-Object { $_.Item -eq 'Deleted' -and $_.Account -eq 'NODOMAIN\gone' -and -not $_.Sid }).Count -eq 1)
    Assert 'Connect as' (@($Iis | Where-Object { $_.Kind -eq 'IIS ConnectAs' -and $_.Item -eq 'Web/app/files' }).Count -eq 1)
    Assert 'anonymous account, IUSR left out' ((@($Iis | Where-Object { $_.Kind -eq 'IIS Anonymous' } | ForEach-Object { $_.Item }) -join '|') -eq 'Web/pub')
    Assert 'no built-in account is listed' (-not @($Rows | Where-Object { $_.Account -match '^(NT |LocalSystem|IIS APPPOOL)' }).Count)

    Set-Content -LiteralPath "$Temp\redirection.config" -Value "<configuration><configurationRedirection enabled='true' path='x' /></configuration>"
    Assert 'shared configuration is a problem' (@(& $Scan $Temp | Where-Object { $_.Kind -eq 'Problem' -and $_.Item -eq 'IIS' }).Count -eq 1)

    # Tasks
    function Get-ScheduledTask {
        foreach ($T in @('User_Feed_Synchronization-{9BC4F187-1FCF-44C9-B194-B261829AE673}', 'Interactive'), @('OneDrive Standalone Update Task-S-1-5-21-1-2-3-1000', 'Interactive'),
            @('OneDrive Reporting Task-S-1-5-21-1-2-3-1000', 'Password'), @('Own job', 'Password'), @('Own interactive', 'Interactive')) {
            [pscustomobject]@{ TaskName = $T[0]; TaskPath = '\'; State = 'Ready'; Principal = [pscustomobject]@{ UserId = $User; LogonType = $T[1] } }
        }
    }
    function Export-ScheduledTask { throw 'not here' }
    $Tasks = @(& $Scan $Temp | Where-Object { $_.Kind -eq 'Task' } | ForEach-Object { $_.Item }) -join '|'
    Assert 'only tasks with a stored password are listed' ($Tasks -eq '\OneDrive Reporting Task-S-1-5-21-1-2-3-1000|\Own job')
    Remove-Item Function:\Get-ScheduledTask, Function:\Export-ScheduledTask

    # Reporting Services, with a stand-in for WMI
    $Rs = @{ Service = 'SQLServerReportingServices'; Broken = $false; LogonType = 0 }
    function Get-CimInstance {
        param($Namespace, $ClassName)
        if ($ClassName -eq 'Win32_Service') { return [pscustomobject]@{ Name = $Rs.Service; State = 'Running'; StartName = $User } }
        if ($Rs.Broken) { throw 'Invalid namespace' }
        if ($Namespace -like '*\Admin') {
            return [pscustomobject]@{ InstanceName = 'SSRS'; UnattendedExecutionAccount = $User; DatabaseLogonType = $Rs.LogonType; DatabaseLogonAccount = $User
                VirtualDirectoryReportServer = 'ReportServer'; SecureConnectionLevel = [int]$Rs.SecureLevel }
        }
        if ($Namespace -like '*\RS_SSRS') { return [pscustomobject]@{ Name = 'v15' }, [pscustomobject]@{ Name = 'v16' } }
        [pscustomobject]@{ Name = 'RS_SSRS' }
    }
    function Get-Ssrs { @(& $Scan $Temp | Where-Object { $_.Kind -like 'SSRS*' -or $_.Item -in 'Reporting Services', $Rs.Service } | ForEach-Object { $_.Kind }) -join '|' }
    Assert 'SSRS: service, execution and database account, each once' ((Get-Ssrs) -eq 'Service|SSRS Execution|SSRS Database')
    $Rs.LogonType = 2
    Assert 'SSRS: database through the service account is not listed again' ((Get-Ssrs) -eq 'Service|SSRS Execution')
    $Rs.Broken = $true
    Assert 'SSRS: unreadable WMI is a problem' ((Get-Ssrs) -eq 'Service|Problem')
    $Rs.Service = 'Other'
    Assert 'SSRS: without its service nothing is read' ((Get-Ssrs) -eq 'Service')

    # Its data sources and subscriptions. A real class, because of the out parameters.
    Add-Type -TypeDefinition @'
using System;
public class FakeDef { public string CredentialRetrieval = "Store"; public bool WindowsCredentials = true; public string UserName; public bool Enabled = true; }
public class FakeRef { public string Reference = "/Shared"; }
public class FakeSource { public string Name; public object Item; }
public class FakeItem { public string Path; public string TypeName; }
public class FakeValue { public string Name; public string Value; }
public class FakeField { public string ParameterName; public string FieldAlias; }
public class FakeDelivery { public string Extension = "Report Server FileShare"; public object[] ParameterValues; }
public class FakeState { public bool DisabledByUser; }
public class FakePlan { public object Item; }
public class FakeSub { public string SubscriptionID; public string Path = "/R1"; public string Description; public bool IsDataDriven; public FakeDelivery DeliverySettings; }
public class FakeReportServer {
    public string User; public string Url; public int Timeout; public bool NoRights; public bool Express;
    FakeDelivery Share(string name, string value) { return new FakeDelivery { ParameterValues = new object[] { new FakeValue { Name = name, Value = value } } }; }
    public string[] GetPermissions(string path) { return NoRights ? new string[0] : new[] { "Read" }; }
    public FakeItem[] ListChildren(string path, bool recursive) {
        return new[] { new FakeItem { Path = "/Shared", TypeName = "DataSource" }, new FakeItem { Path = "/Sql", TypeName = "DataSource" }, new FakeItem { Path = "/Off", TypeName = "DataSource" },
            new FakeItem { Path = "/R1", TypeName = "Report" }, new FakeItem { Path = "/Bad", TypeName = "Report" }, new FakeItem { Path = "/Bad2", TypeName = "Report" }, new FakeItem { Path = "/F", TypeName = "Folder" } };
    }
    public FakeDef GetDataSourceContents(string path) {
        if (path == "/Sql") return new FakeDef { UserName = "sa_app", WindowsCredentials = false };
        return new FakeDef { UserName = User, Enabled = path != "/Off" };
    }
    public FakeSource[] GetItemDataSources(string path) {
        if (path != "/R1") throw new Exception("broken item");
        return new[] { new FakeSource { Name = "Own", Item = new FakeDef { UserName = User } }, new FakeSource { Name = "Ref", Item = new FakeRef() },
            new FakeSource { Name = "Integrated", Item = new FakeDef { UserName = User, CredentialRetrieval = "Integrated" } } };
    }
    public FakeSub[] ListSubscriptions(string path) {
        if (Express) throw new Exception("not supported in this edition (rsOperationNotSupported)");
        return new[] { new FakeSub { Description = "share", DeliverySettings = Share("USERNAME", User) },
            new FakeSub { Description = "default", DeliverySettings = Share("DEFAULTCREDENTIALS", "True") },
            new FakeSub { Description = "mail", DeliverySettings = new FakeDelivery { Extension = "Report Server Email" } },
            new FakeSub { Description = "driven", IsDataDriven = true, SubscriptionID = "1" } };
    }
    public string GetDataDrivenSubscriptionProperties(string id, out FakeDelivery delivery, out FakePlan plan, out string text, out FakeState active, out string status, out string type, out string match, out FakeValue[] values) {
        delivery = new FakeDelivery { ParameterValues = new object[] { new FakeField { ParameterName = "USERNAME", FieldAlias = "u" } } };
        plan = new FakePlan { Item = new FakeDef { UserName = User } };
        text = status = type = match = ""; active = new FakeState(); values = null;
        return "owner";
    }
}
'@
    $Rs.Service = 'SQLServerReportingServices'
    $Rs.Broken = $false
    $Web = New-Object FakeReportServer -Property @{ User = $User }
    $Asked = New-Object Collections.ArrayList
    $Reserved = @{ Application = 'ReportServerWebApp', 'ReportServerWebService', 'ReportServerWebService'; UrlString = 'http://+:81', 'https://srv.contoso.com:443', 'http://+:80' }
    function Invoke-CimMethod { param($InputObject, $MethodName) [pscustomobject]$Reserved }
    function New-WebServiceProxy { param($Uri, [switch]$UseDefaultCredential) [void]$Asked.Add($Uri); if ($Uri -like 'http:*' -and $Rs.NoHttp) { throw 'refused' }; $Web }
    function Get-SavedAccount { @(& $Scan $Temp | Where-Object { $_.Kind -in 'SSRS DataSource', 'SSRS Subscription' -or ($_.Kind -eq 'Problem' -and $_.Item -like '*Reporting*') }) }
    $Rows = @(Get-SavedAccount)
    $Found = @($Rows | Where-Object { $_.Kind -ne 'Problem' } | ForEach-Object { "$($_.Kind):$($_.Item)" }) -join '|'
    Assert 'SSRS: saved accounts, without references, SQL logins and integrated ones' ($Found -eq 'SSRS DataSource:/Shared|SSRS DataSource:/Off|SSRS DataSource:/R1 (Own)|SSRS Subscription:/R1 (subscription: share)|SSRS Subscription:/R1 (subscription: driven) (query)')
    Assert 'SSRS: a disabled data source says so' ((@($Rows | Where-Object { $_.State -eq 'Disabled' } | ForEach-Object { $_.Item }) -join '|') -eq '/Off')
    Assert 'SSRS: unreadable items are one problem with a count' (@($Rows | Where-Object { $_.Item -eq '2 of the Reporting Services data sources' -and $_.Note -eq '/Bad: broken item' }).Count -eq 1)
    Assert 'SSRS: an account from a query is a problem' (@($Rows | Where-Object { $_.Item -eq '1 of the Reporting Services subscriptions' }).Count -eq 1)
    Assert 'SSRS: http on this computer is asked first' (($Asked -join '|') -eq 'http://localhost:80/ReportServer/ReportService2010.asmx?wsdl')
    $Asked.Clear(); $Rs.NoHttp = $true
    [void](Get-SavedAccount)
    Assert 'SSRS: the next URL is tried' ($Asked.Count -eq 2 -and $Asked[1] -like 'https://srv.contoso.com:443/ReportServer/*')
    $Asked.Clear(); $Rs.SecureLevel = 1; $Reserved.UrlString = 'http://+:81', 'https://+:443', 'http://+:80'
    [void](Get-SavedAccount)
    Assert 'SSRS: https only when it is required, localhost certificate accepted' (($Asked -join '|') -eq 'https://localhost:443/ReportServer/ReportService2010.asmx?wsdl' -and ('LocalhostCertificate' -as [type]))
    [Net.ServicePointManager]::ServerCertificateValidationCallback = $null
    $Web.Express = $true
    Assert 'SSRS: an edition without subscriptions is no problem' (-not @(Get-SavedAccount | Where-Object { $_.Item -like '*subscriptions' }).Count)
    $Web.NoRights = $true
    Assert 'SSRS: no rights is a problem' (@(Get-SavedAccount | Where-Object { $_.Kind -eq 'Problem' -and $_.Note -like 'no rights*' }).Count -eq 1)
    Remove-Item Function:\Get-CimInstance, Function:\Invoke-CimMethod, Function:\New-WebServiceProxy
    $env:COMPUTERNAME = $RealName

    # Whole run with a stand-in for the servers, in its own process
    $Runner = "$Temp\run.ps1"
    Set-Content -LiteralPath $Runner -Value @"
function global:Invoke-Command {
    [CmdletBinding()] param([string[]]`$ComputerName, `$ScriptBlock)
    foreach (`$C in `$ComputerName | Where-Object { `$_ -ne 'DEAD' }) {
        [pscustomobject]@{ PSComputerName = `$C; Kind = 'Service'; Item = 'SvcA'; State = 'Running'; Account = 'NODOMAIN\gone'; Sid = ''; Note = '' }
        [pscustomobject]@{ PSComputerName = `$C; Kind = 'Task'; Item = '\TaskB'; State = 'Ready'; Account = 'NODOMAIN\gone'; Sid = ''; Note = '' }
        [pscustomobject]@{ PSComputerName = `$C; Kind = 'Done'; Item = ''; State = ''; Account = ''; Sid = ''; Note = '' }
    }
}
& '$Script' -ComputerName `$args[0] -ExcludeServers OLD.contoso.com,TYPO -CsvPath '$Temp\out.csv'
exit `$LASTEXITCODE
"@
    $Text = (powershell -NoProfile -ExecutionPolicy Bypass -File $Runner 'WEB1,OLD,DEAD') -join "`n"
    Assert 'an unreachable server exits 3' ($LASTEXITCODE -eq 3)
    Assert 'the unreachable server is named' ($Text -match 'DEAD: NOT CHECKED')
    Assert 'an excluded server is left out, a typo is reported' ($Text -match "'TYPO' matches none" -and $Text -match 'Checking 2 server')
    Assert 'every place is on the screen' ($Text -match 'SvcA' -and $Text -match 'TaskB')
    $Csv = @(Import-Csv -LiteralPath "$Temp\out.csv")
    Assert 'CSV has one row per place' ($Csv.Count -eq 2 -and $Csv[0].Server -eq 'WEB1' -and $Csv[0].Account -eq 'NODOMAIN\gone')
    powershell -NoProfile -ExecutionPolicy Bypass -File $Runner 'WEB1' | Out-Null
    Assert 'everything checked exits 0' ($LASTEXITCODE -eq 0)

    # A run with accounts that are in AD: a copy of the script with a stand-in for the lookup
    $Copy = "$Temp\copy.ps1"
    $StandIn = "function Get-AccountInfo { param(`$Account, `$Sid, `$Credential) ConvertTo-AccountInfo -Values @{ pwdlastset = '$($Set.ToFileTime())'; useraccountcontrol = '512'
        objectcategory = `$(if (`$Account -like '*`$') { 'CN=ms-DS-Group-Managed-Service-Account,CN=Schema' } else { 'CN=Person,CN=Schema' }) } }`r`nfunction Get-RealAccountInfo {"
    Set-Content -LiteralPath $Copy -Value (Get-Content -LiteralPath $Script -Raw).Replace('function Get-AccountInfo {', $StandIn)
    Set-Content -LiteralPath $Runner -Value @"
function global:Invoke-Command {
    [CmdletBinding()] param([string[]]`$ComputerName, `$ScriptBlock)
    [pscustomobject]@{ PSComputerName = 'WEB1'; Kind = 'Service'; Item = 'SvcA'; State = 'Running'; Account = 'CONTOSO\svc_a'; Sid = 'S-1-5-21-1-2-3-1'; Note = '' }
    [pscustomobject]@{ PSComputerName = 'WEB1'; Kind = 'Service'; Item = 'SvcG'; State = 'Running'; Account = 'CONTOSO\gmsa_b`$'; Sid = 'S-1-5-21-1-2-3-2'; Note = '' }
    [pscustomobject]@{ PSComputerName = 'WEB1'; Kind = 'Done'; Item = ''; State = ''; Account = ''; Sid = ''; Note = '' }
}
& '$Copy' -ComputerName WEB1 -CsvPath '$Temp\out2.csv'
exit `$LASTEXITCODE
"@
    $Text = (powershell -NoProfile -ExecutionPolicy Bypass -File $Runner) -join "`n"
    Assert 'a gMSA is counted, not listed' ($LASTEXITCODE -eq 0 -and $Text -match '1 managed service account' -and $Text -match '1 account\(s\) in 1 place' -and $Text -match 'svc_a' -and $Text -notmatch 'gmsa_b|SvcG')
    $Csv = @(Import-Csv -LiteralPath "$Temp\out2.csv")
    Assert 'a gMSA is not in the CSV' ($Csv.Count -eq 1 -and $Csv[0].Account -eq 'CONTOSO\svc_a')

    powershell -NoProfile -ExecutionPolicy Bypass -File $Script | Out-Null
    Assert 'no server given exits 2' ($LASTEXITCODE -eq 2)
}
finally {
    $env:COMPUTERNAME = $RealName
    Remove-Item -LiteralPath $Temp -Recurse -Force
}

if ($script:Failed) { Write-Host "$script:Failed failed"; exit 1 }
Write-Host 'All passed'
exit 0
