<#
.SYNOPSIS
    Import-KeePassCsv.ps1 1.0.0 - puts the passwords of a CSV file into a
    KeePass 2.x database. Made for the file that Set-ServiceAccountPassword.ps1
    writes with -CsvPath.

.DESCRIPTION
    Each row (columns Title, UserName, Password, URL, Notes) becomes an entry in
    one group of the database. An entry with the same user name is updated; its
    old password stays in the entry's history. Passwords are never shown.

    Left out:
      - rows marked "NOT APPLIED" and DEMO passwords: they are set nowhere
      - an entry that was changed after the CSV file was written, because its
        password is probably the newer one (-Force updates it anyway)
      - a user that is twice in the file or in the group

    After saving, the database is opened again and every password is compared
    with the file. Uses KeePass.exe 2.x as the library. Windows PowerShell 5.1.

    -WhatIf shows what would be done and saves nothing.

    Exit code:
      0 = done
      2 = script error
      3 = a row was not imported and needs a look

.PARAMETER CsvPath
    The CSV file.

.PARAMETER KeePassDatabase
    The .kdbx file. Close it in KeePass first.

.PARAMETER KeyFile
    KeePass key file, if the database uses one.

.PARAMETER UseWindowsAccount
    The database is protected with the Windows user account.

.PARAMETER NoMasterPassword
    The database has no master password (key file or Windows account only).

.PARAMETER KeePassGroup
    Group in the database, made when missing. Default "Service Accounts".

.PARAMETER KeePassExePath
    KeePass.exe 2.x. Default: the standard install folder.

.PARAMETER Force
    Also update entries that were changed after the CSV file was written.

.PARAMETER DeleteCsv
    Delete the CSV file (passwords in plain text) when every row was imported
    and checked.

.PARAMETER MailTo
    Who gets the -Debug mail. Also -MailFrom and -SmtpServer; all three can be
    set in gab_scripts.settings.psd1 instead.

.EXAMPLE
    .\Import-KeePassCsv.ps1 -CsvPath D:\new.csv -KeePassDatabase D:\it.kdbx -WhatIf

.EXAMPLE
    .\Import-KeePassCsv.ps1 -CsvPath D:\new.csv -KeePassDatabase D:\it.kdbx -DeleteCsv
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$CsvPath,
    [string]$KeePassDatabase,
    [string]$KeyFile,
    [switch]$UseWindowsAccount,
    [switch]$NoMasterPassword,
    [string]$KeePassGroup = 'Service Accounts',
    [string]$KeePassExePath,
    [switch]$Force,
    [switch]$DeleteCsv,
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

function Read-PasswordCsv {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "CSV file not found: $Path" }
    $Rows = @(Import-Csv -LiteralPath $Path -Encoding UTF8)
    if (-not $Rows.Count) { throw "The CSV file has no rows: $Path" }
    $Columns = $Rows[0].PSObject.Properties.Name
    foreach ($C in 'UserName', 'Password') { if ($Columns -notcontains $C) { throw "The CSV file has no $C column: $Path" } }
    return $Rows
}

# What to do with one row: Add, Update, Same, Ignore (nothing to import) or
# Problem (needs a look). $Entry: Password and Modified of the matching entries.
function Get-RowAction {
    param($Row, [int]$TimesInFile, [object[]]$Entry, [datetime]$CsvTime, [bool]$Force)
    $Result = { param($Action, $Text) [pscustomobject]@{ Action = $Action; Text = $Text } }
    if ("$($Row.Notes)" -like 'NOT APPLIED*') { return & $Result 'Ignore' 'left out: marked NOT APPLIED, this password was never set' }
    if ("$($Row.Password)" -like 'DEMO-*') { return & $Result 'Ignore' 'left out: DEMO password' }
    if (-not "$($Row.UserName)".Trim()) { return & $Result 'Problem' 'NOT imported: no user name' }
    if (-not $Row.Password) { return & $Result 'Problem' 'NOT imported: no password' }
    if ($TimesInFile -gt 1) { return & $Result 'Problem' 'NOT imported: this user is in the file more than once' }
    $Entry = @($Entry | Where-Object { $_ })
    if (-not $Entry.Count) { return & $Result 'Add' 'new entry' }
    if ($Entry.Count -gt 1) { return & $Result 'Problem' 'NOT imported: the group has more than one entry for this user' }
    if ($Entry[0].Password -ceq $Row.Password) { return & $Result 'Same' 'already in KeePass' }
    if ($Entry[0].Modified -gt $CsvTime -and -not $Force) {
        return & $Result 'Problem' ('NOT imported: the entry was changed on {0:yyyy-MM-dd HH:mm}, after this file was written (-Force to update it anyway)' -f $Entry[0].Modified)
    }
    return & $Result 'Update' 'password updated, the old one is in the history'
}

function Import-KeePassLibrary {
    param([string]$ExePath)
    if (-not $ExePath) {
        $ExePath = @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ } |
            ForEach-Object { Join-Path $_ 'KeePass Password Safe 2\KeePass.exe' } |
            Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    }
    if (-not $ExePath -or -not (Test-Path -LiteralPath $ExePath)) { throw 'KeePass.exe (2.x) not found. Give its path with -KeePassExePath.' }
    [void][Reflection.Assembly]::LoadFrom((Resolve-Path -LiteralPath $ExePath).ProviderPath)
}

function Get-KeePassKey {
    param([string]$Database, [string]$KeyFile, [bool]$UseWindowsAccount, [bool]$NoMasterPassword)
    $Key = New-Object KeePassLib.Keys.CompositeKey
    if (-not $NoMasterPassword) {
        $Master = Read-Host -AsSecureString "Master password of $(Split-Path -Leaf $Database)"
        $Key.AddUserKey((New-Object KeePassLib.Keys.KcpPassword((New-Object Net.NetworkCredential('', $Master)).Password)))
    }
    if ($KeyFile) { $Key.AddUserKey((New-Object KeePassLib.Keys.KcpKeyFile((Resolve-Path -LiteralPath $KeyFile).ProviderPath))) }
    if ($UseWindowsAccount) { $Key.AddUserKey((New-Object KeePassLib.Keys.KcpUserAccount)) }
    return $Key
}

function Open-KeePassDatabase {
    param([string]$Database, $Key)
    $Db = New-Object KeePassLib.PwDatabase
    $Db.Open([KeePassLib.Serialization.IOConnectionInfo]::FromPath((Resolve-Path -LiteralPath $Database).ProviderPath), $Key, $null)
    return $Db
}

# The group at the top level of the database, or nothing
function Find-KeePassGroup {
    param($Db, [string]$Name)
    foreach ($G in $Db.RootGroup.Groups) { if ($G.Name -eq $Name) { return $G } }
}

# KeePass entries of one user
function Find-KeePassEntry {
    param($Group, [string]$UserName)
    if ($Group) { foreach ($E in $Group.Entries) { if ($E.Strings.ReadSafe('UserName') -eq $UserName) { $E } } }
}

function Set-KeePassEntry {
    param($Db, $Group, $Row)
    $Entry = Find-KeePassEntry -Group $Group -UserName $Row.UserName.Trim()
    $Values = [ordered]@{ Password = $Row.Password }
    if ($Entry) {
        # The old password stays in the entry history
        $Entry.CreateBackup($Db)
        foreach ($F in 'URL', 'Notes') { if ($Row.$F) { $Values[$F] = $Row.$F } }
    }
    else {
        $Entry = New-Object KeePassLib.PwEntry($true, $true)
        $Group.AddEntry($Entry, $true)
        $Values['UserName'] = $Row.UserName.Trim()
        $Values['Title'] = if ($Row.Title) { $Row.Title } else { $Row.UserName.Trim() }
        foreach ($F in 'URL', 'Notes') { $Values[$F] = "$($Row.$F)" }
    }
    foreach ($F in $Values.Keys) {
        $Entry.Strings.Set($F, (New-Object KeePassLib.Security.ProtectedString(($F -eq 'Password'), "$($Values[$F])")))
    }
    $Entry.Touch($true)
}

if ($MyInvocation.InvocationName -eq '.') { return }

$ScriptVersion = '1.0.0'
$MailDebug = [bool]$PSBoundParameters['Debug']
# -Debug alone would make every ShouldProcess ask; -WhatIf and -Confirm still count
$NoAsking = $MailDebug -and -not $WhatIfPreference -and -not $PSBoundParameters['Confirm']
$DebugPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'
$Lines = New-Object 'System.Collections.Generic.List[string]'
$Rows = @()
function Add-Line {
    param([string]$Text)
    $Lines.Add($Text)
    Write-Host $Text
}

# Every end of the script goes through here
function Complete-Run {
    param([int]$Code)
    if ($MailDebug) {
        $Helper = @("$PSScriptRoot\..\Common\Send-DebugMail.ps1", "$PSScriptRoot\Common\Send-DebugMail.ps1") |
            Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if ($Helper) {
            . $Helper
            $Known = @{}
            foreach ($Path in $CsvPath, $KeePassDatabase, $KeyFile, $KeePassExePath) {
                if ($Path) { $Known[$Path] = 'file'; $Known[(Split-Path -Leaf $Path)] = 'file' }
            }
            if ($KeePassGroup -ne 'Service Accounts') { $Known[$KeePassGroup] = 'group' }
            foreach ($Name in $Rows | ForEach-Object { "$($_.UserName)".Trim() }) {
                $Domain, $User = if ($Name -match '\\') { $Name -split '\\', 2 } else { ($Name -split '@', 2)[1, 0] }
                if ($Domain) { $Known[$Domain] = 'domain' }
                if ($User) { $Known[$User] = 'user' }
            }
            Write-Host (Send-MaskedReportMail -SettingsFile (Join-Path $PSScriptRoot 'Import-KeePassCsv.settings.psd1') `
                    -Subject "Import-KeePassCsv $ScriptVersion debug" -Lines ($Lines.ToArray() + "Exit code: $Code") -Known $Known `
                    -MailTo $MailTo -MailFrom $MailFrom -SmtpServer $SmtpServer)
        }
        else { Write-Host 'WARN   Debug mail NOT sent: Common\Send-DebugMail.ps1 is missing.' }
    }
    exit $Code
}
trap { Add-Line "ERROR  $($_.Exception.GetBaseException().Message)"; Complete-Run 2 }

Add-Line "=== Import-KeePassCsv $ScriptVersion"
if (-not $CsvPath -or -not $KeePassDatabase) { throw 'Give -CsvPath and -KeePassDatabase.' }
$Rows = Read-PasswordCsv $CsvPath
$CsvFile = Get-Item -LiteralPath $CsvPath
$CsvPath = $CsvFile.FullName
$CsvTime = $CsvFile.LastWriteTime
if (-not (Test-Path -LiteralPath $KeePassDatabase -PathType Leaf)) { throw "KeePass database not found: $KeePassDatabase" }
Import-KeePassLibrary -ExePath $KeePassExePath
if (Get-Process -Name KeePass -ErrorAction SilentlyContinue) {
    Add-Line 'WARN   KeePass is running. Close this database there, or its next save can undo this import.'
}
$Key = Get-KeePassKey -Database $KeePassDatabase -KeyFile $KeyFile -UseWindowsAccount $UseWindowsAccount -NoMasterPassword $NoMasterPassword
$Db = Open-KeePassDatabase -Database $KeePassDatabase -Key $Key
$Group = Find-KeePassGroup -Db $Db -Name $KeePassGroup

# Plan
$Real = @($Rows | Where-Object { (Get-RowAction -Row $_ -TimesInFile 1 -CsvTime $CsvTime).Action -ne 'Ignore' })
$Plan = @(foreach ($Row in $Rows) {
        $Name = "$($Row.UserName)".Trim()
        $Entries = @(Find-KeePassEntry -Group $Group -UserName $Name | ForEach-Object {
                [pscustomobject]@{ Password = $_.Strings.ReadSafe('Password'); Modified = $_.LastModificationTime.ToLocalTime() }
            })
        $Todo = Get-RowAction -Row $Row -TimesInFile @($Real | Where-Object { "$($_.UserName)".Trim() -eq $Name }).Count -Entry $Entries -CsvTime $CsvTime -Force $Force
        [pscustomobject]@{ Row = $Row; Name = $(if ($Name) { $Name } else { '(no name)' }); Action = $Todo.Action; Text = $Todo.Text }
    })
foreach ($P in $Plan) { Add-Line "$(if ($P.Action -eq 'Problem') { 'WARN   ' } else { '  ' })$($P.Name) - $($P.Text)" }
$Change = @($Plan | Where-Object { $_.Action -in 'Add', 'Update' })
$Problems = @($Plan | Where-Object { $_.Action -eq 'Problem' })
$Count = "$(@($Plan | Where-Object { $_.Action -eq 'Add' }).Count) new, $(@($Plan | Where-Object { $_.Action -eq 'Update' }).Count) updated, " +
    "$(@($Plan | Where-Object { $_.Action -eq 'Same' }).Count) already there, $(@($Plan | Where-Object { $_.Action -eq 'Ignore' }).Count) left out, $($Problems.Count) not imported"

# Save, then read everything back from the file
if ($Change.Count) {
    if (-not ($NoAsking -or $PSCmdlet.ShouldProcess($KeePassDatabase, "import: $Count"))) {
        $Db.Close()
        Add-Line "Nothing was saved. It would be: $Count."
        Complete-Run 0
    }
    if (-not $Group) {
        $Group = New-Object KeePassLib.PwGroup($true, $true, $KeePassGroup, [KeePassLib.PwIcon]::Folder)
        $Db.RootGroup.AddGroup($Group, $true)
    }
    foreach ($P in $Change) { Set-KeePassEntry -Db $Db -Group $Group -Row $P.Row }
    $Db.Modified = $true
    $Db.Save($null)
}
$Db.Close()
$Db = Open-KeePassDatabase -Database $KeePassDatabase -Key $Key
$Group = Find-KeePassGroup -Db $Db -Name $KeePassGroup
foreach ($P in $Plan | Where-Object { $_.Action -in 'Add', 'Update', 'Same' }) {
    $Saved = @(Find-KeePassEntry -Group $Group -UserName $P.Name)
    if ($Saved.Count -ne 1 -or $Saved[0].Strings.ReadSafe('Password') -cne $P.Row.Password) { throw "$($P.Name): the database does not hold the password of the file. Keep the CSV file." }
}
$Db.Close()
Add-Line "Done and checked: $Count."

if ($Problems.Count) {
    Add-Line "WARN   The CSV file is still there, with passwords in plain text: $CsvPath"
    Complete-Run 3
}
if ($DeleteCsv -and ($NoAsking -or $PSCmdlet.ShouldProcess($CsvPath, 'delete the CSV file'))) {
    Remove-Item -LiteralPath $CsvPath -Force -Confirm:$false
    Add-Line 'CSV file deleted.'
}
else { Add-Line "WARN   Delete the CSV file, it holds passwords in plain text: $CsvPath" }
Complete-Run 0
