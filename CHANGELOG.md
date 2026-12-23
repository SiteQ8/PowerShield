# Changelog

## Unreleased

- `-Module Firewall,TLSCrypto` works through `powershell.exe -File` as well, where the two names used to arrive as
  one that does not exist.

## 2.1.0, 2026-12-22

**If you ran an earlier version with `-Fix`, compare the server with a backup.** It called
`New-Item -Force` on registry keys that already existed, and that deletes what a key
holds. One of them was `Control\Lsa`.

- Registry values are written without touching the rest of their key.
- The file is plain ASCII, so Windows PowerShell 5.1 can read it. Its long dashes used to
  end a string in the middle of the line.
- A setting that is missing is reported as missing. It used to take the value of the check
  before it.
- The CSV and JSON reports are written. Their functions stood after the line that called
  them.
- Every change is recorded with the value it replaced. The copies that the README promised
  were never made.
- `-DryRun` says which findings `-Fix` would change.
- TLS 1.0 and 1.1 count as on when nothing is set, which is how Windows Server 2019 and
  2022 behave.
- The firewall is read as it is in force, logon auditing and ciphers with a slash in their
  name are found, and the modules run in their order.
- The compliance matrix is gone, because its STIG numbers had no source.
- The section numbers are those of the CIS Microsoft Windows Server 2022 Benchmark, version
  5.0.0. They came from two older editions.
- `-Fix` reports a change only when the setting reads back as wanted. It leaves a stricter
  UAC prompt and a notice that is already there, and lists the services that stop with
  another one.
- Sample submission set to never, and protection against Spectre and Meltdown that is
  switched off, no longer pass.
- Remote Desktop and virtualization based security are also read from the group policy.
- The report and the project page were laid out again.

## 2.0.0, 2026-03-09

- Twelve modules, from account policies to TLS.
- `-Audit`, `-DryRun`, `-Fix`, `-Module` and `-Profile`.
- An HTML report and a score.
