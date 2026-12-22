<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/about/logo-dark.svg">
    <img src="docs/about/logo.svg" height="84" alt="PowerShield">
  </picture>
</p>
<!-- /logo -->

# PowerShield

PowerShield checks how a Windows server is set and, when you ask, tightens it. It is one
PowerShell script for Windows Server 2019 and 2022. It makes 126 checks in twelve
modules, most of them from the CIS Benchmark, and writes the results as HTML, CSV and
JSON. For 48 of the checks it can also make the change.

**Look up every setting, its value and where it is read:
https://siteq8.github.io/PowerShield/**

## Run it

In Windows PowerShell 5.1 or newer, as administrator:

```powershell
git clone https://github.com/SiteQ8/PowerShield.git
cd PowerShield

.\PowerShield.ps1 -Audit                            # report, change nothing
.\PowerShield.ps1 -DryRun                           # report, and mark what -Fix would change
.\PowerShield.ps1 -Fix -Module Firewall,EventLogs   # change these two modules
```

| Parameter | What it does |
| --- | --- |
| `-Audit` | Reports only. This is what runs when no mode is given |
| `-DryRun` | Reports, and says after each finding whether `-Fix` would change it |
| `-Fix` | Reports and changes what can be changed |
| `-Module LIST` | Runs only these modules, separated by commas |
| `-Profile NAME` | A label for the report: `level1`, `level2` or `stig`. The checks stay the same |
| `-Version`, `-Help` | |

Each line has the result, where the check comes from and what was found:

```
4. Windows Firewall, CIS 9
  [PASS] CIS 9.1: Domain profile: on
  [WARN] CIS 9.1: Domain log of dropped packets: off
6. Network, CIS 18.4, 18.6 and 18.10
  [FAIL] CIS 18.4.3: SMBv1: on (critical)
  [INFO]      -Fix would change this
```

The log, the HTML report and the same results as CSV and JSON go to
`C:\PowerShield\Logs`. With `-Fix` there is one file more, which lists every change with
the value the setting had before.

## What it checks

| Module | Checks | With a fix | What it looks at |
| --- | --- | --- | --- |
| `AccountPolicies` | 9 | | Password history, age, length and complexity, and lockout |
| `LocalPolicies` | 12 | | Built in accounts, sign in, SMB signing, NTLM, UAC |
| `AuditPolicy` | 15 | | What the Security log records |
| `Firewall` | 12 | 3 | The three profiles, their defaults and their log |
| `Defender` | 9 | | Protection in real time, signatures, address randomisation, virtualization based security |
| `NetworkSecurity` | 7 | 2 | SMBv1 and SMB encryption, WinRM, LLMNR, NetBIOS, IPv6, Remote Desktop |
| `Services` | 20 | 20 | Services a server seldom needs |
| `RegistryHardening` | 14 | 14 | LSA protection, WDigest, WinRM, PowerShell logging, UAC, automatic sign in |
| `EventLogs` | 6 | 4 | Size of four logs, Sysmon, PowerShell module logging |
| `TLSCrypto` | 12 | 4 | SSL and TLS versions, weak ciphers |
| `WindowsUpdate` | 3 | | Automatic updates, last update, waiting restart |
| `AdditionalHardening` | 7 | 1 | Sign in notice, AutoPlay, BitLocker, Print Spooler, shares, processor flaws, administrators |

Most checks carry the section of the benchmark they come from. The numbers are those of the
CIS Microsoft Windows Server 2022 Benchmark, version 5.0.0. They move from one edition to
the next, so match them with the edition you are assessed against. The list of services is
from the benchmark for Windows clients, because the one for servers names the Print Spooler
alone. NIST stands for SP 800-52 on TLS, Microsoft for its documentation, and Practice marks
a check that is common practice and has no number.

## What -Fix changes

| Part | What it does | Think of this first |
| --- | --- | --- |
| Services | Stops and disables those that are running, and stops the services that depend on them | The list holds IIS, FTP, SNMP and Routing and Remote Access. Leave the module out on a server that offers one of them |
| TLS | Turns off SSL 2.0, SSL 3.0, TLS 1.0 and TLS 1.1 for servers | Old clients can no longer connect. It takes effect after a restart |
| Network | Turns off SMBv1 and LLMNR | Old scanners, printers and storage boxes may still speak SMBv1 |
| Registry | Writes the fourteen values of the module. One of them turns on the firewall for the domain | LSA protection keeps out password filters and smart card drivers that are not signed for it. With Secure Boot it is also kept in the firmware, and only the opt-out tool of Microsoft takes it back |
| Event logs | Gives four logs more room | The Security log grows to 192 MB |
| Firewall | Turns on a profile that is off | Traffic that no rule allows is dropped from that moment |
| Sign in notice | Writes a short title and text where they are empty | Replace it with the words your organisation approved |

After each change the script reads the setting again, and says so when it did not take.
There is no undo. The file of changes tells you what to put back by hand, so take a
snapshot of the server first and try it on a test server before a live one.

## Limits

- The audit policy is read from the output of `auditpol` in English. On a server in
  another language that module reports every line as not set.
- On a domain controller the built in accounts are skipped, because there are no local
  ones.
- Settings that a group policy holds come back at the next refresh. Change them there.
- A high score is not a certificate of compliance.

Use it only on servers you own or have written permission to test.

To add a check, see [CONTRIBUTING.md](CONTRIBUTING.md). To report a security problem, see
[SECURITY.md](SECURITY.md).

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

PowerShield is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). When Microsoft changes a default in a new release of the server, the value is corrected in the index and wherever the book quotes it. It adds:

- An index of 126 Windows Server settings, each with the value it should have and where to read it (chapter 5, Principles of Security Engineering and Risk)
- What a server keeps of its passwords in memory, and the three settings that stop it (chapter 6, Identity, Access and National Digital Identity)
- The events a server has to record for an analyst to have a trail to follow (chapter 19, Security Operations, Threat Intelligence and Incident Response)

The [About page](https://siteq8.github.io/PowerShield/about/) shows where each of these lands in the book.

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

&rlm;PowerShield أداة لمدير الخوادم تقرأ 126 إعدادا في خادم ويندوز وتبين القيمة التي ينبغي أن يكون عليها كل إعداد، ثم تغير 48 منها إذا طلبت ذلك.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

إذا غيرت مايكروسوفت إعدادا افتراضيا في إصدار جديد من الخادم صححت قيمته في الفهرس وفي كل موضع يذكرها من الكتاب.

- ما يبقى من كلمات المرور في ذاكرة الخادم، والإعدادات الثلاثة التي تمنعه (الفصل 6، الهوية والمصادقة وإدارة الصلاحيات)
- فهرس من 126 إعدادا في Windows Server، لكل إعداد قيمته المطلوبة ومكان قراءته (الفصل 8، أمن الأنظمة ونقاط النهاية)
- الأحداث التي يجب أن يسجلها الخادم حتى يجد المحلل أثرا يتبعه (الفصل 14، مراقبة الأمن والعمليات الأمنية)

في [صفحة عن الأداة](https://siteq8.github.io/PowerShield/about/ar/) موضع كل إضافة من فصول الكتاب.

<br clear="both">

</div>
<!-- /about -->

## License

MIT. See [LICENSE](LICENSE).
