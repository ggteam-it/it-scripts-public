# Test-Llmnr

Checks that LLMNR is disabled. Changes no settings. Windows PowerShell 5.1.

LLMNR counts as **disabled** only when `EnableMulticast` is the DWORD `0` under
`HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`. A missing value or any
other value counts as enabled. To disable it, use Group Policy: Computer
Configuration > Administrative Templates > Network > DNS Client > **Turn off
multicast name resolution** = Enabled.

NetBIOS over TCP/IP and mDNS are not checked.

## Usage

```powershell
.\Test-Llmnr.ps1                                        # this computer (PDQ Deploy)
.\Test-Llmnr.ps1 -ComputerName PC01,PC02                # remote computers
.\Test-Llmnr.ps1 -ComputerName (Get-Content .\pcs.txt) -Credential CORP\admin
.\Test-Llmnr.ps1 -Report                                # send the run to InfraPortal
.\Test-Llmnr.ps1 -Debug -MailTo you@example.com         # mail the masked output
```

Remote computers need PowerShell remoting (WinRM) and an account that may use it.
They are written to `%ProgramData%\LlmnrCheck\LlmnrCheck_<time>.csv`, or to
`-CsvPath`. The CSV holds real computer names.

| Exit code | Meaning |
|-----------|---------|
| 0 | Disabled (on all computers) |
| 1 | Enabled (on at least one) |
| 2 | Script error |
| 3 | At least one computer could not be checked |

With several computers the highest code wins. PDQ treats every code other than 0
as failed, so a computer with LLMNR on shows as failed.
