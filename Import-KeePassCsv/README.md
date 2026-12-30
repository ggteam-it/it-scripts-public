# Import-KeePassCsv

Puts the passwords of a CSV file into a KeePass 2.x database. Made for the file
that [Set-ServiceAccountPassword](../Set-ServiceAccountPassword/) writes with
`-CsvPath`. Needs Windows PowerShell 5.1 and KeePass 2.x on the same computer.

## Usage

Close the database in KeePass first.

```powershell
.\Import-KeePassCsv.ps1 -CsvPath D:\new.csv -KeePassDatabase D:\it.kdbx -WhatIf      # only show
.\Import-KeePassCsv.ps1 -CsvPath D:\new.csv -KeePassDatabase D:\it.kdbx              # import
.\Import-KeePassCsv.ps1 -CsvPath D:\new.csv -KeePassDatabase D:\it.kdbx -DeleteCsv   # and delete the file
```

It asks for the master password. For other protection use `-KeyFile`,
`-UseWindowsAccount` and `-NoMasterPassword`. KeePass in another folder:
`-KeePassExePath`. `-Report` sends the run to InfraPortal, `-Debug` mails the
masked output. Passwords are never shown, sent or mailed.

## What it does

The entries go into the group `Service Accounts` (`-KeePassGroup`), found by
user name:

| In KeePass | Result |
|------------|--------|
| no entry | new entry |
| other password | updated, the old password stays in the entry's history |
| same password | nothing |
| entry changed after the CSV file was written | not imported, `-Force` to update it anyway |
| more than one entry for the user | not imported |

Rows marked `NOT APPLIED` and `DEMO-` passwords are left out: they are set
nowhere. After saving, the database is opened again and every password is
compared with the file.

The CSV file holds passwords in plain text. `-DeleteCsv` deletes it, but only
when no row was left with a problem.

## CSV columns

`UserName` and `Password` are needed; `Title`, `URL` and `Notes` are optional.

| Exit code | Meaning |
|-----------|---------|
| 0 | Done |
| 2 | Script error |
| 3 | A row was not imported and needs a look |
