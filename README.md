# <img src="docs/about/mark.svg" width="36" height="36" alt="" align="center"> PowerShield

<!-- film -->
![Ten seconds of the PowerShield list: a search for SMB leaves four settings, then the network module is ticked and the command for it is copied](docs/flow.gif)

Reads the settings of a Windows server, says what each should be and changes only the modules you choose.

**[How it works](https://siteq8.github.io/PowerShield/)** | [بالعربية](#بالعربية)
<!-- /film -->

It is one PowerShell script for Windows Server 2019 and 2022. It makes 126 checks in
twelve modules, most of them from the CIS Benchmark, and writes the results as HTML, CSV
and JSON. For 48 of the checks it can also make the change.

The film shows the list on the tool's page and not a run of the script.
[The list](https://siteq8.github.io/PowerShield/#settings) has every setting with its value
and the place it is read from.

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
| `-Version` | Prints the version |
| `-Help` | Prints these options and the names of the modules |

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
| `LocalPolicies` | 12 | | Built-in accounts, sign-in, SMB signing, NTLM, UAC |
| `AuditPolicy` | 15 | | What the Security log records |
| `Firewall` | 12 | 3 | The three profiles, their defaults and their log |
| `Defender` | 9 | | Real-time protection, signatures, address randomisation, virtualization-based security |
| `NetworkSecurity` | 7 | 2 | SMBv1 and SMB encryption, WinRM, LLMNR, NetBIOS, IPv6, Remote Desktop |
| `Services` | 20 | 20 | Services a server seldom needs |
| `RegistryHardening` | 14 | 14 | LSA protection, WDigest, WinRM, PowerShell logging, UAC, automatic sign-in |
| `EventLogs` | 6 | 4 | Size of four logs, Sysmon, PowerShell module logging |
| `TLSCrypto` | 12 | 4 | SSL and TLS versions, weak ciphers |
| `WindowsUpdate` | 3 | | Automatic updates, last update, waiting restart |
| `AdditionalHardening` | 7 | 1 | Sign-in notice, AutoPlay, BitLocker, Print Spooler, shares, processor flaws, administrators |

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
| Sign-in notice | Writes a short title and text where they are empty | Replace it with the words your organisation approved |

After each change the script reads the setting again, and says so when it did not take.
There is no undo. The file of changes tells you what to put back by hand, so take a
snapshot of the server first and try it on a test server before a live one.

## Limits

- GitHub checks the syntax of the script on a Windows machine at every change. This
  version has no recorded run on a Windows server yet, so begin with `-Audit` on a test
  server and [open an issue](https://github.com/SiteQ8/PowerShield/issues) for what it gets
  wrong.
- The audit policy is read from the output of `auditpol` in English. On a server in
  another language that module reports every line as not set.
- On a domain controller the built-in accounts are skipped, because there are no local
  ones.
- Settings that a group policy holds come back at the next refresh. Change them there.
- A high score is not a certificate of compliance.

Use it only on servers you own or have written permission to test.

To add a check, see [CONTRIBUTING.md](CONTRIBUTING.md). To report a security problem, see
[SECURITY.md](SECURITY.md).

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

My textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), has the list of settings in chapter 5, the three that keep passwords out of a server's memory in chapter 6, and the events a server has to record in chapter 19.

PowerShield is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
![عشر ثوان من قائمة PowerShield، بحث عن SMB يبقي أربعة إعدادات، ثم اختيار قسم الشبكة ونسخ أمره](docs/flow-ar.gif)

يقرأ إعدادات خادم ويندوز ويبين لك الصحيح منها، ولا يغير إلا الأقسام التي تختارها.

**[شرحها](https://siteq8.github.io/PowerShield/ar/)**
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

في كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/) قائمة الإعدادات نفسها في الفصل الثامن، والثلاثة التي تبعد كلمات المرور عن ذاكرة الخادم في الفصل السادس، والأحداث التي يسجلها حتى يجد المحلل أثرا يتبعه في الفصل الرابع عشر.

&rlm;PowerShield من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## License

MIT. See [LICENSE](LICENSE).
