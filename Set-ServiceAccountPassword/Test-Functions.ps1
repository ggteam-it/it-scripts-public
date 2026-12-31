# Checks for the parts of Set-ServiceAccountPassword.ps1 that need no server,
# no domain and no KeePass. Run: powershell -File .\Test-Functions.ps1
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Set-ServiceAccountPassword.ps1') -FunctionsOnly

$script:Failed = 0
function Assert {
    param([string]$Name, [bool]$Condition)
    if ($Condition) { Write-Host "ok    $Name" }
    else { Write-Host "FAIL  $Name"; $script:Failed++ }
}

# --- passwords ---
$All = foreach ($i in 1..500) { ConvertTo-PlainText (New-AccountPassword -UserName 'CONTOSO\abc') }
Assert 'password is 20 characters' (@($All | Where-Object { $_.Length -ne 20 }).Count -eq 0)
Assert 'password has upper, lower, digit and symbol' (@($All | Where-Object {
    $_ -cnotmatch '[A-Z]' -or $_ -cnotmatch '[a-z]' -or $_ -notmatch '[0-9]' -or $_ -notmatch '[!#*+\-=?@_]' }).Count -eq 0)
Assert 'password uses only the safe characters' (@($All | Where-Object { $_ -notmatch '^[A-Za-z0-9!#*+\-=?@_]+$' }).Count -eq 0)
Assert 'password does not contain the user name' (@($All | Where-Object { $_ -like '*abc*' }).Count -eq 0)
Assert 'passwords differ' (@($All | Sort-Object -CaseSensitive -Unique).Count -eq 500)

# --- user and server lists ---
$File = [IO.Path]::GetTempFileName()
try {
    Set-Content -LiteralPath $File -Value '# comment', '', '  SRV01  ', 'srv01', 'SRV02'
    $List = @(Read-NameList -Value $File)
    Assert 'list file: blanks, comments and duplicates dropped' (($List -join ',') -eq 'SRV01,SRV02')
    $List = @(Read-NameList -Value 'a,b', 'B', ' c ')
    Assert 'list on the command line: commas and duplicates' (($List -join ',') -eq 'a,b,c')
}
finally { Remove-Item -LiteralPath $File -Force }

# --- account names (uses the current local or domain account) ---
$Me = [Security.Principal.WindowsIdentity]::GetCurrent()
$Domain, $User = $Me.Name -split '\\', 2
Assert 'DOMAIN\user gives the account SID' ((Get-AccountSid $Me.Name) -eq $Me.User.Value)
Assert 'a SID is returned as is' ((Get-AccountSid $Me.User.Value) -eq $Me.User.Value)
if ($Domain -eq $env:COMPUTERNAME) {
    Assert '.\user is the local account' ((Get-AccountSid ".\$User") -eq $Me.User.Value)
}
Assert 'LocalSystem matches nobody' ((Get-AccountSid 'LocalSystem') -ne $Me.User.Value)
Assert 'unknown name gives nothing' ($null -eq (Get-AccountSid 'NOSUCHDOMAIN\nosuchuser'))

# --- "Log on as a service" right (read only; nothing is granted here) ---
. ([scriptblock]::Create($LogonRightCode))
if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Assert 'Administrators have the backup privilege' (Test-LogonRight -Sid 'S-1-5-32-544' -Right 'SeBackupPrivilege')
    Assert 'Everyone has no service logon right' (-not (Test-LogonRight -Sid 'S-1-1-0' -Right 'SeServiceLogonRight'))
    Assert 'an unknown SID has no right, no error' (-not (Test-LogonRight -Sid 'S-1-5-21-1-2-3-99999' -Right 'SeServiceLogonRight'))
}
else { Write-Host 'skip  logon right checks need an elevated PowerShell' }

# --- CSV export ---
$Csv = Join-Path $env:TEMP ('sap-test-{0}.csv' -f [guid]::NewGuid().ToString('N'))
try {
    Initialize-CsvStore -Path $Csv
    $P1 = New-AccountPassword -UserName 'CONTOSO\svc1'
    $P2 = New-AccountPassword -UserName 'CONTOSO\svc2'
    Add-CsvPassword -Path $Csv -UserName 'CONTOSO\svc1' -Password $P1 -Notes 'SRV01 Service a'
    Add-CsvPassword -Path $Csv -UserName 'CONTOSO\svc2' -Password $P2 -Notes 'SRV02 AppPool b'
    Set-CsvStatus -Path $Csv -UserName 'CONTOSO\svc2' -Status 'NOT APPLIED'
    $Rows = @(Import-Csv -LiteralPath $Csv)
    Assert 'CSV keeps one row per user' ($Rows.Count -eq 2)
    Assert 'CSV keeps the password' ($Rows[0].Password -ceq (ConvertTo-PlainText $P1))
    Assert 'CSV status goes into the notes' ($Rows[1].Notes -like 'NOT APPLIED*' -and $Rows[0].Notes -notlike 'NOT APPLIED*')
    $Rules = @((Get-Acl -LiteralPath $Csv).Access)
    Assert 'CSV is readable by the current user only' ($Rules.Count -eq 1 -and $Rules[0].IdentityReference.Value -eq $Me.Name)
    $Refused = $false
    try { Initialize-CsvStore -Path $Csv } catch { $Refused = $true }
    Assert 'an existing CSV is not overwritten' $Refused
}
finally { Remove-Item -LiteralPath $Csv -Force -ErrorAction SilentlyContinue }

# --- a CSV that cannot be written must not leave KeePass ahead of AD ---
# (KeePass is not needed: its two write functions are replaced here)
$script:Undone = $false
function Set-KeePassPassword { param($Store, $UserName, $Password, $Notes) 'undo-token' }
function Undo-KeePassPassword { param($Store, $Undo) $script:Undone = ($Undo -eq 'undo-token') }
$Csv = Join-Path $env:TEMP ('sap-test-{0}.csv' -f [guid]::NewGuid().ToString('N'))
try {
    Initialize-CsvStore -Path $Csv
    $Lock = [IO.File]::Open($Csv, 'Open', 'ReadWrite', 'None')
    $Threw = $false
    try { $null = Save-NewPassword -Store 'store' -CsvPath $Csv -UserName 'CONTOSO\svc1' -Password (New-AccountPassword -UserName 'svc1') -Notes 'n' }
    catch { $Threw = $true }
    finally { $Lock.Dispose() }
    Assert 'locked CSV: saving fails and the KeePass entry is put back' ($Threw -and $script:Undone)
}
finally { Remove-Item -LiteralPath $Csv -Force -ErrorAction SilentlyContinue }

# --- -UpdateOnly only pushes a password that AD accepts ---
function New-FakeAccount([string]$Current, [bool]$Locked) {
    $Context = [pscustomobject]@{ Current = $Current; Principal = $null }
    $Principal = [pscustomobject]@{ SamAccountName = 'svc1'; Context = $Context; Locked = $Locked }
    $Context.Principal = $Principal
    $Context | Add-Member ScriptMethod ValidateCredentials { param($u, $p) (-not $this.Principal.Locked) -and $p -ceq $this.Current }
    $Principal | Add-Member ScriptMethod IsAccountLockedOut { $this.Locked }
    $Principal | Add-Member ScriptMethod UnlockAccount { $this.Locked = $false }
    [pscustomobject]@{ Principal = $Principal }
}
$Secure = New-AccountPassword -UserName 'svc1'
$Text = ConvertTo-PlainText $Secure
Assert 'current password is accepted' (Test-AccountPassword -Account (New-FakeAccount $Text $false) -Password $Secure)
Assert 'old password is rejected' (-not (Test-AccountPassword -Account (New-FakeAccount 'other' $false) -Password $Secure))
$Locked = New-FakeAccount $Text $true
Assert 'unlock reports that it unlocked' ((Unlock-AccountIfLocked -Account $Locked) -eq $true)
Assert 'after unlocking, the password is accepted' (Test-AccountPassword -Account $Locked -Password $Secure)
Assert 'unlock reports nothing to do' ((Unlock-AccountIfLocked -Account $Locked) -eq $false)

# --- after a failed AD reset both stores are put right, whichever one fails ---
function Undo-KeePassPassword { param($Store, $Undo) throw 'kdbx not writable' }
$Csv = Join-Path $env:TEMP ('sap-test-{0}.csv' -f [guid]::NewGuid().ToString('N'))
try {
    Initialize-CsvStore -Path $Csv
    Add-CsvPassword -Path $Csv -UserName 'CONTOSO\svc1' -Password $Secure -Notes 'n'
    $Problems = @(Undo-NewPassword -Store 'store' -Undo 'undo-token' -CsvPath $Csv -UserName 'CONTOSO\svc1' -Status 'NOT APPLIED')
    Assert 'KeePass undo failure is reported' ($Problems.Count -eq 1 -and $Problems[0] -like '*kdbx not writable*')
    Assert 'the CSV row is still marked' (@(Import-Csv -LiteralPath $Csv)[0].Notes -like 'NOT APPLIED*')
}
finally { Remove-Item -LiteralPath $Csv -Force -ErrorAction SilentlyContinue }

# --- a server that cannot translate a listed name must say so ---
function Invoke-Scan([string]$StartName) {
    function Get-CimInstance { param($ClassName) [pscustomobject]@{ Name = 'svcA'; StartName = $StartName; State = 'Running' } }
    function Get-Service { param($Name) }
    function Get-ScheduledTask { }
    & $ScanScript -Sid 'S-1-5-21-1-2-3-1000' -SidFunction ${function:Get-AccountSid}.ToString() -AccountName 'svc_web', 'web.service@contoso.invalid' -RightCode $ServerCode
}
foreach ($N in 'NOSUCHDOMAIN\svc_web', 'svc_web@nosuch.invalid', 'web.service@contoso.invalid') {
    Assert "unresolved listed account is reported: $N" (@(Invoke-Scan $N | Where-Object { $_.Kind -eq 'ScanError' }).Count -eq 1)
}
foreach ($N in 'NOSUCHDOMAIN\other', '.\svc_web', "$env:COMPUTERNAME\svc_web", 'LocalSystem') {
    Assert "no false alarm for: $N" (@(Invoke-Scan $N | Where-Object { $_.Kind -eq 'ScanError' }).Count -eq 0)
}

# --- Reporting Services (WMI and its methods are replaced here) ---
# A real class for the web service, because of the out parameters. Like the real
# one it never gives out a password.
Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.Linq;
public class RsDef { public string CredentialRetrieval = "Store"; public bool WindowsCredentials = true; public string UserName; public string Password; public string ConnectString = "db"; }
public class RsSource { public string Name; public object Item; }
public class RsItem { public string Path; public string TypeName; }
public class RsSetting { }
public class RsValue : RsSetting { public string Name; public string Value; }
public class RsField : RsSetting { public string ParameterName; public string FieldAlias; }
public class RsDelivery { public string Extension = "Report Server FileShare"; public RsSetting[] ParameterValues; }
public class RsPlan { public object Item; }
public class RsActive { }
public class RsSub { public string SubscriptionID; public string Path = "/HR/R1"; public string Description = "share"; public bool IsDataDriven; public RsDelivery DeliverySettings; }
public class RsWeb {
    public string User; public string Url; public int Timeout; public bool Full; public bool NoRights; public string Fail = "";
    public List<string> Log = new List<string>();
    RsValue V(string n, string v) { return new RsValue { Name = n, Value = v }; }
    RsDelivery Share(string user) { return new RsDelivery { ParameterValues = new RsSetting[] { V("PATH", @"\\f\s"), V("USERNAME", user) } }; }
    string Show(RsDelivery d) { return d.Extension + "[" + string.Join(",", d.ParameterValues.Select(p => p is RsValue ? ((RsValue)p).Name + "=" + ((RsValue)p).Value : "field")) + "]"; }
    string N(string s) { return s == null ? "null" : s; }
    public string[] GetPermissions(string p) { return NoRights ? new string[0] : new[] { "Read" }; }
    public RsItem[] ListChildren(string p, bool all) {
        if (!Full) return new RsItem[0];
        return new[] { new RsItem { Path = "/Shared", TypeName = "DataSource" }, new RsItem { Path = "/Sql", TypeName = "DataSource" }, new RsItem { Path = "/HR/R1", TypeName = "Report" }, new RsItem { Path = "/HR/Pbi", TypeName = "PowerBIReport" } };
    }
    public RsDef GetDataSourceContents(string p) { if (p == "/Sql") return new RsDef { UserName = "app", WindowsCredentials = false }; return new RsDef { UserName = User }; }
    public void SetDataSourceContents(string p, RsDef d) { if (Fail == "ds") throw new Exception("refused " + d.Password); Log.Add("ds " + p + " " + d.UserName + " " + d.ConnectString + " " + d.Password); }
    public RsSource[] GetItemDataSources(string p) { return new[] { new RsSource { Name = "Own", Item = new RsDef { UserName = User } }, new RsSource { Name = "Other", Item = new RsDef { UserName = "app", WindowsCredentials = false } } }; }
    public void SetItemDataSources(string p, RsSource[] s) { Log.Add("item " + p + " " + string.Join(",", s.Select(x => x.Name + "=" + ((RsDef)x.Item).Password))); }
    public RsSub[] ListSubscriptions(string p) {
        if (!Full) return null;
        return new[] { new RsSub { SubscriptionID = "aaaaaaaa-1", DeliverySettings = Share(User) }, new RsSub { SubscriptionID = "bbbbbbbb-2", DeliverySettings = Share(User) },
            new RsSub { SubscriptionID = "cccccccc-3", IsDataDriven = true }, new RsSub { SubscriptionID = "dddddddd-4", IsDataDriven = true },
            new RsSub { SubscriptionID = "eeeeeeee-5", DeliverySettings = new RsDelivery { Extension = "Report Server Email", ParameterValues = new RsSetting[0] } } };
    }
    public string GetSubscriptionProperties(string id, out RsDelivery d, out string text, out RsActive active, out string status, out string type, out string match, out RsValue[] values) {
        d = Share(User); text = "share"; active = new RsActive(); status = "ok"; type = "SnapshotUpdated"; match = null; values = new[] { V("Year", "2026") }; return "owner";
    }
    public void SetSubscriptionProperties(string id, RsDelivery d, string text, string type, string match, RsValue[] values) { Log.Add("sub " + id + " " + Show(d) + " " + text + " " + type + " " + N(match) + " " + values.Length); }
    public string GetDataDrivenSubscriptionProperties(string id, out RsDelivery d, out RsPlan plan, out string text, out RsActive active, out string status, out string type, out string match, out RsSetting[] values) {
        // 3: query and share of the same account; 4: the query has a login of its own
        d = Share(User); plan = new RsPlan { Item = id[0] == 'c' ? new RsDef { UserName = User } : new RsDef { UserName = "app", WindowsCredentials = false } };
        text = "share"; active = null; status = ""; type = "TimedSubscription"; match = "<x/>"; values = null; return "owner";
    }
    public void SetDataDrivenSubscriptionProperties(string id, RsDelivery d, RsPlan plan, string text, string type, string match, RsSetting[] values) { Log.Add("driven " + id + " " + Show(d) + " " + ((RsDef)plan.Item).Password + " " + type + " " + match + " " + (values == null)); }
}
'@
$Fake = @{ Reserved = 'http://+:80'; Web = (New-Object RsWeb -Property @{ User = $Me.Name }); Uri = ''; Connects = 0; Down = 0; Service = 'SQLServerReportingServices'; Broken = $false; LogonType = 0; Result = 0; Calls = @() }
function Invoke-Ssrs([scriptblock]$Action) {
    function Get-Service { param($Name) if (-not $Name) { [pscustomobject]@{ Name = $Fake.Service } } }
    function Get-ScheduledTask { }
    function Get-CimInstance {
        param($Namespace, $ClassName)
        if ($ClassName -eq 'Win32_Service') { return }
        if ($Fake.Broken) { throw 'Invalid namespace' }
        if ($Namespace -like '*\Admin') {
            return [pscustomobject]@{ InstanceName = 'SSRS'; UnattendedExecutionAccount = $Me.Name; FileShareAccount = $Me.Name; DatabaseLogonType = $Fake.LogonType
                DatabaseLogonAccount = $Me.Name; DatabaseServerName = 'SQL01'; DatabaseName = 'ReportServer'
                VirtualDirectoryReportServer = 'ReportServer'; SecureConnectionLevel = 0 }
        }
        if ($Namespace -like '*\RS_SSRS') { return [pscustomobject]@{ Name = 'V14' }, [pscustomobject]@{ Name = 'V15' } }
        [pscustomobject]@{ Name = 'RS_SSRS' }
    }
    function New-WebServiceProxy { param($Uri, [switch]$UseDefaultCredential) $Fake.Uri = $Uri; $Fake.Connects++; if ($Fake.Down -gt 0) { $Fake.Down--; throw 'starting' }; $Fake.Web }
    function Start-Sleep { param($Seconds) }
    function Invoke-CimMethod {
        param($InputObject, $MethodName, $Arguments)
        if ($MethodName -eq 'ListReservedUrls') { return [pscustomobject]@{ Application = 'ReportServerWebApp', 'ReportServerWebService'; UrlString = 'http://+:81', $Fake.Reserved } }
        $Fake.Calls += @{ Method = $MethodName; Values = $Arguments }; [pscustomobject]@{ HRESULT = $Fake.Result; ExtendedErrors = @("bad $($Arguments.Password)") }
    }
    & $Action
}
$ScanSsrs = { & $ScanScript -Sid $Me.User.Value -SidFunction ${function:Get-AccountSid}.ToString() -AccountName 'x' -RightCode $ServerCode | Where-Object { $_.Kind -ne 'Done' } }
$Items = @(Invoke-Ssrs $ScanSsrs)
Assert 'SSRS: the three accounts are found, each once' ((@($Items | ForEach-Object { $_.Kind } | Sort-Object) -join '|') -eq 'SSRS Database|SSRS Execution|SSRS FileShare')
Assert 'SSRS: report-only text' ((Get-PlannedAction $Items[0] $true) -eq 'would set the password')
$Update = { & $UpdateScript -Item $Items -UserName $Me.Name -Password $Secure -Restart $true -Grant $false -RightCode $ServerCode }
$Results = @(Invoke-Ssrs $Update)
Assert 'SSRS: all three updated' (@($Results | Where-Object { $_.Ok -and $_.Message -eq 'password set' }).Count -eq 3 -and $Fake.Calls.Count -eq 3)
Assert 'SSRS: every method gets the new password' (@($Fake.Calls | Where-Object { $_.Values.Password -cne $Text }).Count -eq 0)
$Db = @($Fake.Calls | Where-Object { $_.Method -eq 'SetDatabaseConnection' })[0].Values
Assert 'SSRS: the database connection keeps server, database, type and account' ($Db.Server -eq 'SQL01' -and $Db.DatabaseName -eq 'ReportServer' -and $Db.CredentialsType -eq 0 -and $Db.UserName -eq $Me.Name)
Assert 'SSRS: argument names of the other two' (@($Fake.Calls | Where-Object { ($_.Method -eq 'SetUnattendedExecutionAccount' -and $_.Values.UserName -eq $Me.Name) -or ($_.Method -eq 'SetFileShareAccount' -and $_.Values.Account -eq $Me.Name) }).Count -eq 2)
$Fake.Result = -2147220938
$Results = @(Invoke-Ssrs $Update)
Assert 'SSRS: an error code is a failure, without the password in the message' (@($Results | Where-Object { -not $_.Ok -and $_.Message -like '*returned -2147220938 bad `*`*`*' }).Count -eq 3)
$Fake.Result = $null
Assert 'SSRS: no result code is a failure' (@(Invoke-Ssrs $Update | Where-Object { -not $_.Ok }).Count -eq 3)
$Fake.LogonType = 2
Assert 'SSRS: database through the service account is not touched' (@(Invoke-Ssrs $ScanSsrs | Where-Object { $_.Kind -eq 'SSRS Database' }).Count -eq 0)
# accounts saved in data sources and subscriptions
$Fake.Web.Full = $true
$Items = @(Invoke-Ssrs $ScanSsrs)
$Saved = @($Items | Where-Object { $_.Kind -in 'SSRS DataSource', 'SSRS Subscription' })
Assert 'SSRS: saved accounts are found, without database logins and mail' ((@($Saved | ForEach-Object { $_.Name }) -join '|') -eq '/Shared|/HR/R1 (Own)|/HR/R1 (subscription: share, aaaaaaaa)|/HR/R1 (subscription: share, bbbbbbbb)|/HR/R1 (subscription: share, cccccccc)|/HR/R1 (subscription: share, dddddddd)')
Assert 'SSRS: a subscription with a second saved password is left to the user' ((@($Saved | Where-Object { $_.State -eq 'by hand' } | ForEach-Object { $_.ItemKey }) -join '|') -eq 'dddddddd-4' -and (Get-PlannedAction $Saved[-1] $true) -like 'would NOT be set*')
Assert 'SSRS: a Power BI report is a note and does not stop -Apply' (@($Items | Where-Object { $_.Kind -eq 'Note' -and $_.State -like '/HR/Pbi*' }).Count -eq 1 -and -not @($Items | Where-Object { $_.Kind -eq 'ScanError' }).Count)
Assert 'SSRS: the web service is asked on the server itself' ($Fake.Uri -eq 'http://localhost:80/ReportServer/ReportService2010.asmx?wsdl')
$Fake.Reserved = 'http://reports.contoso.invalid:80'
Assert 'SSRS: no password over http to another name' (@(Invoke-Ssrs $ScanSsrs | Where-Object { $_.ItemPath -and $_.Kind -ne 'Note' -and $_.State -ne 'by hand' }).Count -eq 0)
$Fake.Reserved = 'http://+:80'
$UpdateSaved = { & $UpdateScript -Item $Saved -UserName $Me.Name -Password $Secure -Restart $true -Grant $false -RightCode $ServerCode }
$Fake.Down = 2; $Fake.Connects = 0
$Results = @(Invoke-Ssrs $UpdateSaved)
Assert 'SSRS: a web service that is still starting is asked again' ($Fake.Connects -eq 3)
Assert 'SSRS: all saved accounts updated, except the one left to the user' ((@($Results | Where-Object { -not $_.Ok } | ForEach-Object { $_.Name }) -join '|') -eq '/HR/R1 (subscription: share, dddddddd)' -and $Results.Count -eq 6)
$Log = $Fake.Web.Log
Assert 'SSRS: shared data source keeps account and connection' ($Log[0] -ceq "ds /Shared $($Me.Name) db $Text")
Assert 'SSRS: only the changed data source of a report is sent' ($Log[1] -ceq "item /HR/R1 Own=$Text")
Assert 'SSRS: subscription keeps its settings, nothing stays nothing' ($Log[2] -ceq "sub aaaaaaaa-1 Report Server FileShare[PATH=\\f\s,USERNAME=$($Me.Name),PASSWORD=$Text] share SnapshotUpdated null 1")
Assert 'SSRS: data-driven subscription gets it for share and query' ($Log[4] -ceq "driven cccccccc-3 Report Server FileShare[PATH=\\f\s,USERNAME=$($Me.Name),PASSWORD=$Text] $Text TimedSubscription <x/> True" -and $Log.Count -eq 5)
$Fake.Web.Fail = 'ds'
Assert 'SSRS: a refused change is a failure without the password in it' (@(Invoke-Ssrs $UpdateSaved | Where-Object { -not $_.Ok -and $_.Name -eq '/Shared' -and $_.Message -eq 'password not set: refused ***' }).Count -eq 1)
$Fake.Down = 99
Assert 'SSRS: no web service: every saved account is a failure' (@(Invoke-Ssrs $UpdateSaved | Where-Object { -not $_.Ok }).Count -eq 6)
Assert 'SSRS: no web service in the scan is a scan error (stops -Apply)' (@(Invoke-Ssrs $ScanSsrs | Where-Object { $_.Kind -eq 'ScanError' }).Count -eq 1)
$Fake.Down = 0; $Fake.Web.NoRights = $true
Assert 'SSRS: no rights is a scan error' (@(Invoke-Ssrs $ScanSsrs | Where-Object { $_.Kind -eq 'ScanError' -and $_.State -like 'no rights*' }).Count -eq 1)
$Fake.Broken = $true
Assert 'SSRS: unreadable WMI is a scan error (stops -Apply)' ((@(Invoke-Ssrs $ScanSsrs | ForEach-Object { $_.Kind }) -join '|') -eq 'ScanError')
$Fake.Service = 'Other'
Assert 'SSRS: without its service nothing is read' (@(Invoke-Ssrs $ScanSsrs).Count -eq 0)

# --- servers and users from an OU (the LDAP search is replaced here) ---
function Search-Directory {
    param($Domain, $Ou, $Filter, $Property, $Credential)
    $script:Asked = [pscustomobject]@{ Domain = $Domain; Ou = $Ou; Filter = $Filter }
    if ($Filter -like '*objectCategory=computer*') {
        @{ dnshostname = 'srv01.contoso.invalid'; name = 'SRV01' }
        @{ dnshostname = $null; name = 'SRV02' }
    }
    else { @{ samaccountname = 'svc_web' }; @{ samaccountname = 'svc_sql' } }
}
$List = @(Get-OuComputer -Ou 'OU=App Servers,DC=contoso,DC=invalid')
Assert 'OU computers: DNS name, else the computer name' (($List -join ',') -eq 'srv01.contoso.invalid,SRV02')
Assert 'OU computers: the domain comes from the OU' ($script:Asked.Domain -eq 'contoso.invalid')
Assert 'OU computers: disabled ones are left out' ($script:Asked.Filter -like '*(!(userAccountControl:1.2.840.113556.1.4.803:=2))*')
$List = @(Get-OuUser -Ou 'OU=Service Accounts,DC=contoso,DC=invalid')
Assert 'OU users: qualified with the domain of the OU' (($List -join ',') -eq 'contoso.invalid\svc_web,contoso.invalid\svc_sql')
Assert 'OU users: enabled users only' ($script:Asked.Filter -like '*objectCategory=person*' -and $script:Asked.Filter -like '*(!(userAccountControl:1.2.840.113556.1.4.803:=2))*')
$Refused = $false
try { $null = Get-OuUser -Ou 'Service Accounts' } catch { $Refused = $true }
Assert 'a plain OU name instead of a distinguished name is refused' $Refused
$List = @(Select-UniqueName -Name 'SRV01', $null, 'srv01', 'SRV02')
Assert 'names from a list and an OU are merged without duplicates' (($List -join ',') -eq 'SRV01,SRV02')

# --- users to ignore ---
$Name = 'contoso.invalid\svc_web'
foreach ($E in 'svc_web', 'SVC_WEB', 'CONTOSO\svc_web', 'svc_web@contoso.invalid') {
    Assert "ignored when written as: $E" ([bool](Find-ExcludedName -Name $Name -Exclude 'other', $E))
}
Assert 'ignored by UPN' ([bool](Find-ExcludedName -Name $Name, 'web.service@contoso.invalid' -Exclude 'web.service@contoso.invalid'))
Assert 'a similar name is not ignored' (-not (Find-ExcludedName -Name $Name -Exclude 'svc_we', 'svc_web2'))
Assert 'nothing to ignore' (-not (Find-ExcludedName -Name $Name -Exclude @()))

# --- report-only run: what -Apply would do ---
function New-Place($Kind, $State, $CanUpdate, $LogonRight = $null) { [pscustomobject]@{ Kind = $Kind; State = $State; CanUpdate = $CanUpdate; LogonRight = $LogonRight } }
Assert 'running service: set and restart' ((Get-PlannedAction (New-Place 'Service' 'Running' $true) $true) -eq 'would set the password and restart')
Assert 'stopped service: set only' ((Get-PlannedAction (New-Place 'Service' 'Stopped' $true) $true) -eq 'would set the password')
Assert 'started pool: set and recycle' ((Get-PlannedAction (New-Place 'AppPool' 'Started' $true) $true) -eq 'would set the password and recycle')
Assert '-NoRestart: set only' ((Get-PlannedAction (New-Place 'AppPool' 'Started' $true) $false) -eq 'would set the password')
$NoRight = New-Place 'Service' 'Running' $true $false
Assert 'service with the right: unchanged text' ((Get-PlannedAction (New-Place 'Service' 'Running' $true $true) $true) -eq 'would set the password and restart')
Assert 'right unknown: unchanged text' ((Get-PlannedAction (New-Place 'Service' 'Running' $true $null) $true) -eq 'would set the password and restart')
Assert 'service without the right: warns the start fails' ((Get-PlannedAction $NoRight $true) -like '*no "Log on as a service" right*-GrantLogonAsService*')
Assert 'service without the right, -GrantLogonAsService: grants first' ((Get-PlannedAction $NoRight $true -Grant) -eq 'would grant "Log on as a service", set the password and restart')
Assert 'pool is not asked for the right' ((Get-PlannedAction (New-Place 'AppPool' 'Started' $true $false) $true) -eq 'would set the password and recycle')
Assert 'task without stored password stays' ((Get-PlannedAction (New-Place 'Task' 'Ready' $false) $true) -like 'no stored password*')
$Dir = Join-Path $env:TEMP ('sap-run-{0}' -f [guid]::NewGuid().ToString('N'))
try {
    $Preview = @{ Version = '9'; Started = Get-Date; Mode = 'REPORT ONLY'; ExitCode = 0; Servers = @(); Users = @(); Items = @(); Attention = @()
        Preview = @(@{ Name = 'CONTOSO\svc_demo'; Notes = 'Used on: X' }) }
    $Result = Write-RunOutput -Folder $Dir -Run $Preview -Line 'x'
    $Row = @(Import-Csv (Join-Path $Dir 'LOCAL_ONLY_real_names\passwords_PREVIEW.csv'))[0]
    Assert 'preview file has the KeePass columns' (($Row.PSObject.Properties.Name -join ',') -eq 'Title,UserName,Password,URL,Notes')
    Assert 'preview password is 20 characters and marked DEMO' ($Row.Password.Length -eq 20 -and $Row.Password -like 'DEMO-*')
    Assert 'preview notes say it is not set' ($Row.Notes -like 'DEMO, not set in AD*')
    Assert 'preview file is not in the bundle' (-not (Test-Path (Join-Path $Dir 'debug_bundle\passwords_PREVIEW.csv')) -and $Result.Clean)
}
finally { Remove-Item -LiteralPath $Dir, "$Dir`_debug_bundle.zip" -Recurse -Force -ErrorAction SilentlyContinue }

# --- masking of names for the debug bundle ---
Add-MaskServer 'SRV01.contoso.invalid'
Add-MaskServer 'WEB02'
Add-MaskUser 'CONTOSO\svc_web'
Add-MaskUser 'web.service@contoso.invalid'
Add-MaskName 'task' 'Nightly <Acme> export'
Add-MaskSecret 'Zz9!secretsecretsecr'
$In = 'CONTOSO\svc_web on srv01 and SRV01.contoso.invalid, web02; web.service@contoso.invalid; dc7.contoso.invalid; CONTOSO\jsmith; ' +
    'CN=John Smith,OU=IT,DC=contoso,DC=invalid; 10.20.30.40; S-1-5-21-1-2-3-1001; \\files9\share; other@else.invalid; pw Zz9!secretsecretsecr'
$Out = Protect-Text $In
foreach ($Real in 'svc_web', 'srv01', 'web02', 'contoso', 'web.service', 'dc7', 'jsmith', 'John', '10.20.30.40', 'S-1-5-21', 'files9', 'else.invalid', 'secretsecret') {
    Assert "masked: $Real" ($Out -notmatch [regex]::Escape($Real))
}
Assert 'one server keeps one alias in both forms' ([regex]::Matches($Out, '<server-1>').Count -eq 2)
Assert 'version numbers and other words stay' ((Protect-Text 'PS 5.1.26100.1 on WEB021 at 12:30:45') -eq 'PS 5.1.26100.1 on WEB021 at 12:30:45')
Assert 'masked text passes the leak check' (@(Find-Leak $Out).Count -eq 0)
Assert 'the leak check finds a real name' (@(Find-Leak 'error on srv01').Count -eq 1)

# a long server name once ran into the next column and its domain got through
Add-MaskServer 'APP9.ad.big.invalid'
$Out = Protect-Text 'APP9.ad.big.invalidService Running; old.big.invalid; reset in AD'
Assert 'a name glued to the next word is still masked' ($Out -notmatch 'big|invalid')
Assert 'the label "ad" of a domain does not mask the word AD' ($Out -like '*reset in AD')
Assert 'the leak check finds what is left of a domain name' (@(Find-Leak '<server-1>.corp.example').Count -eq 1)
$Line = Format-UsageLine -Server 'a-very-long-server-name.contoso.invalid' -Width 20 -Kind 'Service' -Text 'x'
Assert 'columns never run into each other' ($Line -like '*.invalid Service *')

# --- HTML report ---
$Run = @{
    Version = '9.9.9'; Started = Get-Date; Mode = 'CHANGE PASSWORDS'; ExitCode = 1; Servers = @('SRV01.contoso.invalid', 'WEB02')
    Users = @(@{ Name = 'CONTOSO\svc_web'; Password = 'reset in AD' })
    Items = @([pscustomobject]@{ User = 'CONTOSO\svc_web'; Server = 'WEB02'; Kind = 'Task'; Name = 'Nightly <Acme> export'; Path = '\'; State = 'Ready'; Result = 'password not set: WEB02 said no'; Ok = $false })
    Attention = @('CONTOSO\svc_web on WEB02: Task failed')
}
$Html = New-HtmlReport -Run $Run
Assert 'report shows the real names' ($Html -like '*CONTOSO\svc_web*' -and $Html -like '*WEB02*')
Assert 'report encodes names' ($Html -like '*Nightly &lt;Acme&gt; export*')
Assert 'report says attention is required' ($Html -like '*ATTENTION REQUIRED*')
Assert 'report needs no script and no internet' ($Html -notmatch '<script|https?://')
$Safe = New-HtmlReport -Run $Run -Sanitize
Assert 'sanitized report has no real names' ($Safe -notmatch 'svc_web|WEB02|SRV01|contoso|Acme')

# --- run folder, debug bundle and zip ---
$Dir = Join-Path $env:TEMP ('sap-run-{0}' -f [guid]::NewGuid().ToString('N'))
try {
    $Result = Write-RunOutput -Folder $Dir -Run $Run -Line 'INFO  updating CONTOSO\svc_web on WEB02'
    Assert 'local report written' (Test-Path (Join-Path $Dir 'LOCAL_ONLY_real_names\report.html'))
    Assert 'alias map written' ((Get-Content -Raw (Join-Path $Dir 'LOCAL_ONLY_real_names\alias_map.csv')) -like '*svc_web*')
    Assert 'clean bundle is zipped' ($Result.Clean -and (Test-Path $Result.Zip))
    $Bundle = (Get-ChildItem (Join-Path $Dir 'debug_bundle') -File | ForEach-Object { Get-Content -Raw $_.FullName }) -join "`n"
    Assert 'bundle has no real names' ($Bundle -notmatch 'svc_web|WEB02|SRV01|contoso|Acme')

    # --- debug mail (Send-MailMessage is replaced here) ---
    $script:Mail = $null
    function Send-MailMessage { param($SmtpServer, $Port, $From, $To, $Subject, $Body, $Attachments, [switch]$UseSsl) $script:Mail = $PSBoundParameters }
    $Settings = @{ MailSmtpServer = 'relay'; MailFrom = 'a@b.invalid'; MailTo = 'c@d.invalid' }
    $Say = Send-DebugMail -Settings $Settings -Output $Result
    Assert 'clean bundle is mailed with its files' ($script:Mail.Attachments.Count -eq 3 -and $script:Mail.Port -eq 25)
    $script:Mail = $null
    $Say = Send-DebugMail -Settings @{} -Output $Result
    Assert 'no mail without settings' ($null -eq $script:Mail -and $Say -like '*MailSmtpServer*')
    $Result.Clean = $false
    $Say = Send-DebugMail -Settings $Settings -Output $Result
    Assert 'no mail when the leak check found something' ($null -eq $script:Mail -and $Say -like '*NOT sent*')
    $Result.Clean = $true
    function Send-MailMessage { throw 'relay refused' }
    Assert 'a mail failure is reported, not thrown' ((Send-DebugMail -Settings $Settings -Output $Result) -like '*relay refused*')
}
finally { Remove-Item -LiteralPath $Dir, "$Dir`_debug_bundle.zip" -Recurse -Force -ErrorAction SilentlyContinue }

if ($script:Failed) { Write-Host "$script:Failed check(s) failed"; exit 1 }
Write-Host 'All checks passed'
exit 0
