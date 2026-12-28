# Checks for the copy step of Update-FromGitHub.ps1. No network needed.
# Run: powershell -File .\tests\Test-Update-FromGitHub.ps1
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\Update-FromGitHub.ps1') -FunctionsOnly

$script:Failed = 0
function Assert {
    param([string]$Name, [bool]$Condition)
    if ($Condition) { Write-Host "ok    $Name" }
    else { Write-Host "FAIL  $Name"; $script:Failed++ }
}
function New-File($Path, $Text) {
    New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force | Out-Null
    [IO.File]::WriteAllText($Path, $Text)
}

$Base = Join-Path $env:TEMP ('ufg-test-{0}' -f [guid]::NewGuid().ToString('N'))
$Source = Join-Path $Base 'repo'
$Target = Join-Path $Base 'mine'
try {
    New-File "$Source\Tool\Tool.ps1" "`$ScriptVersion = '2.0.0'"
    New-File "$Source\Tool\same.txt" 'same'
    New-File "$Source\Tool\Tool.settings.example.psd1" 'new example'
    New-File "$Source\Tool\new.md" 'new'
    New-File "$Source\.gitignore" 'x'
    New-File "$Source\docs\plan.md" 'x'
    New-File "$Target\Tool\Tool.ps1" "`$ScriptVersion = '1.0.0'"
    New-File "$Target\Tool\same.txt" 'same'
    New-File "$Target\Tool\Tool.settings.example.psd1" 'my edit'
    New-File "$Target\Tool\users.txt" 'mine'

    Assert 'version is read from the script' ((Get-Versions $Target)['Tool\Tool.ps1'] -eq '1.0.0')

    $R = Copy-RepositoryFiles -Source $Source -Target $Target -Backup "$Target\_backup\t" -Preview $true
    Assert 'preview lists what would change' (($R.Changed -join ',') -eq 'Tool\Tool.ps1' -and ($R.Added -join ',') -eq 'Tool\new.md')
    Assert 'preview changes nothing' ((Get-Content -Raw "$Target\Tool\Tool.ps1") -like '*1.0.0*' -and -not (Test-Path "$Target\Tool\new.md"))

    $R = Copy-RepositoryFiles -Source $Source -Target $Target -Backup "$Target\_backup\t" -Preview $false
    Assert 'changed file is replaced' ((Get-Content -Raw "$Target\Tool\Tool.ps1") -like '*2.0.0*')
    Assert 'the old copy is kept in _backup' ((Get-Content -Raw "$Target\_backup\t\Tool\Tool.ps1") -like '*1.0.0*')
    Assert 'new file is added' (Test-Path "$Target\Tool\new.md")
    Assert 'an edited example file stays' ((Get-Content -Raw "$Target\Tool\Tool.settings.example.psd1") -eq 'my edit' -and ($R.Kept -join ',') -eq 'Tool\Tool.settings.example.psd1')
    Assert 'own files are not touched' ((Get-Content -Raw "$Target\Tool\users.txt") -eq 'mine')
    Assert 'git files and design notes are not copied' (-not (Test-Path "$Target\.gitignore") -and -not (Test-Path "$Target\docs"))
    Assert 'old copies do not count as scripts' (@((Get-Versions $Target).Keys).Count -eq 1)

    # --- private repository: token (1.2.0) ---
    Assert 'the default repository is ggteam-it/it-scripts-public' ($Repository -eq 'ggteam-it/it-scripts-public')

    $Zips = Join-Path $Base 'zip'
    New-File "$Zips\in\ggteam-it-it-scripts-public-abc1234\Tool\Tool.ps1" "`$ScriptVersion = '3.0.0'"
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory("$Zips\in", "$Zips\repo.zip")

    # No network: these functions take the place of the web cmdlets
    $global:Calls = @()
    $global:Prompts = 0
    $global:Fail = $false
    function global:Invoke-RestMethod { param($Uri, $Headers, $Proxy, $ProxyCredential, [switch]$ProxyUseDefaultCredentials, [switch]$UseBasicParsing)
        $global:Calls += [pscustomobject]@{ Uri = "$Uri"; Auth = "$($Headers.Authorization)" }
        [pscustomobject]@{ sha = 'abc1234def'; commit = [pscustomobject]@{ committer = [pscustomobject]@{ date = 'today' }; message = 'm' } } }
    function global:Invoke-WebRequest { param($Uri, $OutFile, $Headers, $Proxy, $ProxyCredential, [switch]$ProxyUseDefaultCredentials, [switch]$UseBasicParsing)
        $global:Calls += [pscustomobject]@{ Uri = "$Uri"; Auth = "$($Headers.Authorization)" }
        if ($global:Fail) { throw 'refused' }
        Copy-Item -LiteralPath $global:FakeZip -Destination $OutFile }
    function global:Read-Host { param($Prompt, [switch]$AsSecureString) $global:Prompts++; ConvertTo-SecureString 'ghp_prompted' -AsPlainText -Force }
    $global:FakeZip = "$Zips\repo.zip"
    $Script = Join-Path $PSScriptRoot '..\Update-FromGitHub.ps1'
    $Host1 = Join-Path $Base 'host'
    $TokenPath = "$Host1\Update-FromGitHub.token.xml"

    $Out = & $Script -TargetDir $Host1 -SetToken -WhatIf 6>&1 | Out-String
    Assert '-WhatIf does not save the token' (-not (Test-Path $TokenPath))

    $global:Calls = @()
    $Out = & $Script -TargetDir $Host1 -SetToken 6>&1 | Out-String
    Assert '-SetToken asks for the token and the update runs' ($LASTEXITCODE -eq 0 -and (Test-Path "$Host1\Tool\Tool.ps1"))
    Assert 'the token is saved encrypted' ((Test-Path $TokenPath) -and (Get-Content -Raw $TokenPath) -notmatch 'ghp_prompted')
    Assert 'every request carries the token' ($global:Calls.Count -eq 2 -and @($global:Calls | Where-Object { $_.Auth -ne 'Bearer ghp_prompted' }).Count -eq 0)
    Assert 'the zip of that commit comes from the API' ($global:Calls[-1].Uri -eq 'https://api.github.com/repos/ggteam-it/it-scripts-public/zipball/abc1234def')
    Assert 'the token is not printed' ($Out -notmatch 'ghp_prompted')

    $global:Calls = @(); $global:Prompts = 0
    $null = & $Script -TargetDir $Host1 6>&1
    Assert 'the next run uses the saved token without asking' ($global:Prompts -eq 0 -and $global:Calls[-1].Auth -eq 'Bearer ghp_prompted')

    $null = & $Script -TargetDir $Host1 -Token (ConvertTo-SecureString 'ghp_given' -AsPlainText -Force) 6>&1
    $global:Calls = @()
    $null = & $Script -TargetDir $Host1 6>&1
    Assert '-Token is saved for the next run' ($global:Calls[-1].Auth -eq 'Bearer ghp_given')

    $global:Calls = @()
    $null = & $Script -TargetDir (Join-Path $Base 'anon') 6>&1
    Assert 'without a token no Authorization is sent' ($global:Calls.Count -eq 2 -and $global:Calls[-1].Auth -eq '')

    $global:Fail = $true
    $Out = & $Script -TargetDir (Join-Path $Base 'anon2') 6>&1 | Out-String
    Assert 'a failed download without a token points to -SetToken' ($LASTEXITCODE -eq 1 -and $Out -match '-SetToken')

    [IO.File]::WriteAllText($TokenPath, 'broken')
    $global:Fail = $false; $global:Calls = @()
    $Out = & $Script -TargetDir $Host1 6>&1 | Out-String
    Assert 'an unreadable token file stops with a clear message' ($LASTEXITCODE -eq 1 -and $Out -match 'SetToken' -and $global:Calls.Count -eq 0)
    Remove-Item function:\Invoke-RestMethod, function:\Invoke-WebRequest, function:\Read-Host
    Add-Type 'public class FakeResponse : System.Net.WebResponse { public int StatusCode { get { return 401; } } }'
    $Ex = New-Object System.Net.WebException('x', $null, [System.Net.WebExceptionStatus]::ProtocolError, (New-Object FakeResponse))
    $Hint = Get-DownloadHint -Err ([pscustomobject]@{ Exception = $Ex }) -ProxyUsed $null -HasToken $true
    Assert 'a refused token names the repository and the fix' ($Hint -like '*on ggteam-it/it-scripts-public?*' -and $Hint -like '*-SetToken*')
}
finally { Remove-Item -LiteralPath $Base -Recurse -Force -ErrorAction SilentlyContinue }

if ($script:Failed) { Write-Host "$script:Failed check(s) failed"; exit 1 }
Write-Host 'All checks passed'
exit 0
