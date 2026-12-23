# Contributing to PowerShield

## Adding a check

1. Add it to the `Invoke-` function of its module in `PowerShield.ps1`.
2. Report with `Log-Pass`, `Log-Fail`, `Log-Warn` or `Log-Skip`, and start the text with
   where the check comes from, for example `CIS 1.1.4:`. The numbers are those of the CIS
   Microsoft Windows Server 2022 Benchmark, version 5.0.0.
3. Read the registry with `Get-Reg`. It returns nothing when the value is not there.
4. Put the change inside `if (Test-CanFix) { ... }`. Write the registry with `Set-Reg`.
   After any other change read the setting again and hand the answer to `Confirm-Change`,
   which records it. A value that is stricter than the one you want stays as it is. Never
   use `New-Item -Force` on a registry key: it empties a key that exists.
5. Add a row for the setting to the list in `docs/index.html` and in `docs/ar/index.html`,
   with `data-fix` when `-Fix` changes it, and correct the numbers in the line of its module.
6. Add a sentence to the README if the change can break something.

Windows PowerShell 5.1 has to be able to run it: plain ASCII, no modules to install.

## Before you send it

```powershell
Install-Module PSScriptAnalyzer -Scope CurrentUser
Invoke-ScriptAnalyzer -Path .\PowerShield.ps1 -Severity Error,Warning
.\PowerShield.ps1 -Audit
.\PowerShield.ps1 -DryRun
```

Run it in `powershell.exe` as well as in `pwsh`, on a test server.
