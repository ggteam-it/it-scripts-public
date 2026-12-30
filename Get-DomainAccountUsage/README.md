# Get-DomainAccountUsage

Finds every domain account that is used on the servers of an AD OU, and shows
when its password was last changed, oldest first. **Read only.** Windows
PowerShell 5.1; the ActiveDirectory module is not needed.

To change the passwords, use
[Set-ServiceAccountPassword](../Set-ServiceAccountPassword/).

## Usage

```powershell
.\Get-DomainAccountUsage.ps1 -ServerOU 'OU=Servers,DC=contoso,DC=com'
.\Get-DomainAccountUsage.ps1 -ServerOU 'OU=Servers,DC=contoso,DC=com' -ExcludeServers .\old.txt
.\Get-DomainAccountUsage.ps1 -ComputerName WEB01,WEB02      # or a text file
.\Get-DomainAccountUsage.ps1 -ServerOU '...' -Report        # send the run to InfraPortal
.\Get-DomainAccountUsage.ps1 -ServerOU '...' -Debug         # mail the masked output
```

The OU's enabled computers are checked, those in the OUs under it too. They need
PowerShell remoting (WinRM), and you need local admin rights there
(`-Credential` for another account).

## What it looks at

| Kind | Account of |
|------|------------|
| Service | a Windows service |
| AppPool | an IIS application pool |
| IIS ConnectAs | a site, application or virtual directory ("Connect as") |
| IIS Anonymous | anonymous access |
| Task | a scheduled task ("no stored password": a password change does not affect it) |
| COM+ | a COM+ application |
| SSRS Execution | Reporting Services: the execution account |
| SSRS Database | Reporting Services: the Windows account for its database |
| SSRS FileShare | Reporting Services: the file share account (not in every version) |

The service account of Reporting Services (or Power BI Report Server) is listed
as Service. Set-ServiceAccountPassword changes the passwords of all four.

Local and built-in accounts are left out, and so are the tasks that Windows
(`User_Feed_Synchronization-{...}`) and OneDrive (`OneDrive ... Task-S-1-5-21-...`)
make for every person who signs in, unless one has a stored password. "Not found" means that the server
does not know the name: the account was deleted, or its domain does not answer.

IIS is read from `applicationHost.config`, so the WebAdministration module is not
needed. A server with an IIS shared configuration is reported as a problem.

**Not covered:** `web.config` files and connection strings, SQL Server
credentials and jobs, accounts saved in Reporting Services data sources and
subscriptions, stored credentials, mapped drives, automatic logon,
cluster resources.

## Output

A table of the accounts, then the places of each one (tasks without a stored
password are only counted), then the servers that could not be checked. An account can be in use on those too.

The CSV has one row per place, with real names:
`%ProgramData%\DomainAccountUsage\DomainAccountUsage_<time>.csv`, or `-CsvPath`.

| Exit code | Meaning |
|-----------|---------|
| 0 | Done |
| 2 | Script error |
| 3 | A server or an account could not be (completely) checked |
