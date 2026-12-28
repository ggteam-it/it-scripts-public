# Test-Llmnr

Checks that LLMNR, mDNS and NetBIOS name resolution are disabled. Each of them
lets another computer answer a name query. Changes no settings unless you add
`-Disable`. Windows PowerShell 5.1.

| Protocol | Disabled only when | How to disable |
|----------|--------------------|----------------|
| LLMNR | DWORD `EnableMulticast` = `0` in `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient` | Group Policy: Computer Configuration > Administrative Templates > Network > DNS Client > **Turn off multicast name resolution** = Enabled |
| mDNS | DWORD `EnableMDNS` = `0` in `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters` | Set that value (Group Policy Preferences), then restart |
| NetBIOS | every IP-enabled adapter has option `2` | Adapter > IPv4 > Advanced > WINS > **Disable NetBIOS over TCP/IP**, or DHCP option |

A missing value counts as enabled. So does the NetBIOS default (`0`, "from
DHCP"), even if the DHCP server turns it off. Only adapters that are IP-enabled
at the time of the run are checked. Test on a few computers before you disable
NetBIOS or mDNS: old devices, printers and screen casting may depend on them.

## -Disable

Turns off whatever is still on, locally or with `-ComputerName`: writes the two
registry values and sets "Disable NetBIOS over TCP/IP" on every IP-enabled
adapter. mDNS needs a restart. A domain Group Policy wins over the local LLMNR
value, and an adapter added later starts with the NetBIOS default again.

To undo: delete `EnableMulticast` and `EnableMDNS`, and set the adapter back to
"Default" (Adapter > IPv4 > Advanced > WINS).

## Usage

```powershell
.\Test-Llmnr.ps1                                        # this computer (PDQ Deploy)
.\Test-Llmnr.ps1 -Disable -WhatIf                       # what -Disable would do
.\Test-Llmnr.ps1 -Disable                               # turn all three off (elevated)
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
| 0 | All three disabled (on all computers) |
| 1 | At least one enabled |
| 2 | Script error |
| 3 | At least one computer could not be checked |

With several computers the highest code wins. PDQ treats every code other than 0
as failed, so a computer with any of the three on shows as failed.
