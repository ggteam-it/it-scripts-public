# Checks for Import-KeePassCsv.ps1. The import itself is checked with a new
# database, and only when KeePass 2.x is there (installed, or -KeePassExePath).
# Run: powershell -File .\tests\Test-Import-KeePassCsv.ps1
param([string]$KeePassExePath)
$ErrorActionPreference = 'Stop'
$Exe = $KeePassExePath
$Script = Join-Path $PSScriptRoot '..\Import-KeePassCsv\Import-KeePassCsv.ps1'
. $Script

$script:Failed = 0
function Assert {
    param([string]$Name, [bool]$Condition)
    if ($Condition) { Write-Host "ok    $Name" }
    else { Write-Host "FAIL  $Name"; $script:Failed++ }
}
function New-Row($User, $Password, $Notes = '') { [pscustomobject]@{ Title = $User; UserName = $User; Password = $Password; URL = ''; Notes = $Notes } }

$Temp = Join-Path ([IO.Path]::GetTempPath()) "ImportKeePassCsv_$([guid]::NewGuid())"
New-Item -ItemType Directory -Path $Temp | Out-Null
try {
    # What to do with a row
    $Now = Get-Date
    $Old = [pscustomobject]@{ Password = 'old'; Modified = $Now.AddDays(-1) }
    $New = [pscustomobject]@{ Password = 'old'; Modified = $Now.AddDays(1) }
    function Get-Todo($Row, $Entry, [int]$Times = 1, [bool]$Force = $false) { (Get-RowAction -Row $Row -TimesInFile $Times -Entry $Entry -CsvTime $Now -Force $Force).Action }
    Assert 'unknown user: new entry' ((Get-Todo (New-Row 'a' 'x')) -eq 'Add')
    Assert 'older entry: update' ((Get-Todo (New-Row 'a' 'x') $Old) -eq 'Update')
    Assert 'same password: nothing' ((Get-Todo (New-Row 'a' 'old') $New) -eq 'Same')
    Assert 'only the case differs: update' ((Get-Todo (New-Row 'a' 'OLD') $Old) -eq 'Update')
    Assert 'entry newer than the file: not overwritten' ((Get-Todo (New-Row 'a' 'x') $New) -eq 'Problem')
    Assert 'entry newer than the file, -Force: update' ((Get-Todo (New-Row 'a' 'x') $New 1 $true) -eq 'Update')
    Assert 'two entries: not imported' ((Get-Todo (New-Row 'a' 'x') @($Old, $Old)) -eq 'Problem')
    Assert 'twice in the file: not imported' ((Get-Todo (New-Row 'a' 'x') $null 2) -eq 'Problem')
    Assert 'NOT APPLIED is left out' ((Get-Todo (New-Row 'a' 'x' 'NOT APPLIED (AD reset failed) - n')) -eq 'Ignore')
    Assert 'DEMO password is left out' ((Get-Todo (New-Row 'a' 'DEMO-abc')) -eq 'Ignore')
    Assert 'no password: not imported' ((Get-Todo (New-Row 'a' '')) -eq 'Problem')

    # File
    $Csv = "$Temp\new.csv"
    Set-Content -LiteralPath $Csv -Value 'Account,PasswordLastSet', 'a,b'
    $Message = try { Read-PasswordCsv $Csv } catch { "$_" }
    Assert 'another kind of CSV is refused' ($Message -like '*no UserName column*')

    if (-not $Exe) { $Exe = @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | ForEach-Object { "$_\KeePass Password Safe 2\KeePass.exe" } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1 }
    if (-not $Exe) { Write-Host 'skip  the import itself: KeePass 2.x not found (-KeePassExePath)' }
    else {
        # A new database with one entry, protected by a key file
        Import-KeePassLibrary -ExePath $Exe
        $File = "$Temp\test.kdbx"
        $KeyPath = "$Temp\test.key"
        Set-Content -LiteralPath $KeyPath -Value ([guid]::NewGuid())
        $Key = Get-KeePassKey -KeyFile $KeyPath -NoMasterPassword $true
        $Db = New-Object KeePassLib.PwDatabase
        $Db.New([KeePassLib.Serialization.IOConnectionInfo]::FromPath($File), $Key)
        $Group = New-Object KeePassLib.PwGroup($true, $true, 'Service Accounts', [KeePassLib.PwIcon]::Folder)
        $Db.RootGroup.AddGroup($Group, $true)
        Set-KeePassEntry -Db $Db -Group $Group -Row (New-Row 'CONTOSO\svc_old' 'before')
        $Db.Save($null)
        $Db.Close()

        $Heb = -join [char[]](0x05E9, 0x05DC, 0x05D5, 0x05DD)
        $Second = 'aB3!#*+-=?@_",;'
        function Set-Csv([object[]]$Row) { $Row | Export-Csv -LiteralPath $Csv -NoTypeInformation -Encoding UTF8; (Get-Item $Csv).LastWriteTime = (Get-Date).AddMinutes(1) }
        function Invoke-Import {
            $script:Text = (powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $Script -CsvPath $Csv -KeePassDatabase $File -KeyFile $KeyPath -NoMasterPassword -KeePassExePath $Exe @args) -join "`n"
            $script:Code = $LASTEXITCODE
        }
        function Get-Saved([string]$User) {
            $Db = Open-KeePassDatabase -Database $File -Key $Key
            Find-KeePassEntry -Group (Find-KeePassGroup -Db $Db -Name 'Service Accounts') -UserName $User
        }
        Set-Csv (New-Row 'CONTOSO\svc_old' 'after-1' 'n'), (New-Row 'CONTOSO\svc_new' $Second $Heb), (New-Row 'CONTOSO\svc_no' 'zzz' 'NOT APPLIED (AD reset failed) - n')

        $Hash = (Get-FileHash $File).Hash
        Invoke-Import -WhatIf
        Assert '-WhatIf saves nothing' ($Code -eq 0 -and (Get-FileHash $File).Hash -eq $Hash -and $Text -match '1 new, 1 updated')

        Invoke-Import
        $E = Get-Saved 'CONTOSO\svc_old'
        Assert 'import exits 0 and keeps the file' ($Code -eq 0 -and (Test-Path $Csv))
        Assert 'no password on the screen' ($Text -notmatch 'after-1|aB3|zzz|before')
        Assert 'entry updated, old password in the history' ($E.Strings.ReadSafe('Password') -ceq 'after-1' -and $E.History.UCount -eq 1 -and $E.History.GetAt(0).Strings.ReadSafe('Password') -ceq 'before')
        $E = Get-Saved 'CONTOSO\svc_new'
        Assert 'new entry, special characters and Hebrew kept' ($E.Strings.ReadSafe('Password') -ceq $Second -and $E.Strings.ReadSafe('Notes') -ceq $Heb -and $E.Strings.ReadSafe('Title') -eq 'CONTOSO\svc_new')
        Assert 'the password is stored protected' $E.Strings.Get('Password').IsProtected
        Assert 'NOT APPLIED row is not in KeePass' (-not (Get-Saved 'CONTOSO\svc_no'))

        Set-Csv (New-Row 'CONTOSO\svc_new' 'stale')
        (Get-Item $Csv).LastWriteTime = (Get-Date).AddDays(-1)
        Invoke-Import -DeleteCsv
        Assert 'an older file does not overwrite, exits 3, is not deleted' ($Code -eq 3 -and (Test-Path $Csv) -and (Get-Saved 'CONTOSO\svc_new').Strings.ReadSafe('Password') -ceq $Second)

        Set-Csv (New-Row 'CONTOSO\svc_new' 'last')
        Invoke-Import -DeleteCsv
        Assert '-DeleteCsv deletes after the import' ($Code -eq 0 -and -not (Test-Path $Csv) -and (Get-Saved 'CONTOSO\svc_new').Strings.ReadSafe('Password') -ceq 'last')
        # Nobody listens at this mail address, so nothing is sent
        Set-Csv (New-Row 'CONTOSO\svc_new' 'debug-1')
        Invoke-Import -DeleteCsv -Debug -MailTo a@b.invalid -MailFrom a@b.invalid -SmtpServer 127.0.0.1
        Assert '-Debug does not ask' ($Code -eq 0 -and -not (Test-Path $Csv) -and (Get-Saved 'CONTOSO\svc_new').Strings.ReadSafe('Password') -ceq 'debug-1')
        Invoke-Import
        Assert 'missing file exits 2' ($Code -eq 2)
    }
}
finally { Remove-Item -LiteralPath $Temp -Recurse -Force }

if ($script:Failed) { Write-Host "$script:Failed failed"; exit 1 }
Write-Host 'All passed'
exit 0
