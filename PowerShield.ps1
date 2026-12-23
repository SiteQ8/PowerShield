<#
.SYNOPSIS
    PowerShield: hardening checks for Windows Server 2019 and 2022.
.DESCRIPTION
    Makes 126 checks in twelve modules, most of them from the CIS Benchmark for Windows Server, and writes the
    results as text, HTML, CSV and JSON. It only reads, unless it is started with -Fix.
    The section numbers are those of the CIS Microsoft Windows Server 2022 Benchmark, version 5.0.0.
.PARAMETER Audit
    Report only. This is what runs when no mode is given.
.PARAMETER DryRun
    Report, and say after each finding whether -Fix would change it.
.PARAMETER Fix
    Report, and change what can be changed.
.PARAMETER Module
    Run only these modules, separated by commas.
.PARAMETER Profile
    A label for the report: level1, level2 or stig. The checks stay the same.
.EXAMPLE
    .\PowerShield.ps1 -Audit
.EXAMPLE
    .\PowerShield.ps1 -DryRun -Module Firewall,TLSCrypto
.NOTES
    Ali AlEnezi, MIT licence.
    Keep this file in plain ASCII. Windows PowerShell 5.1 reads a script that has no byte order mark in the local
    code page, where a long dash ends in a quotation mark and breaks the line.
.LINK
    https://github.com/SiteQ8/PowerShield
#>

#Requires -RunAsAdministrator
#Requires -Version 5.1

[CmdletBinding()]
param(
    [switch]$Audit,
    [switch]$Fix,
    [switch]$DryRun,
    [ValidateSet('level1','level2','stig')]
    [string]$Profile = 'level1',
    [string[]]$Module,
    [switch]$Report,    # a report is written every time; kept for older command lines
    [switch]$Version,
    [switch]$Help
)

# A setting that is not there is read as $null and each check decides what that means, so errors stay quiet.
# Strict mode stays off for the same reason: it would drop the line and leave the value of the check before.
$ErrorActionPreference = 'SilentlyContinue'

$Script:Release = '2.1.0'    # not VERSION: names ignore case here, and that one is the -Version switch
$Script:Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$Script:Dir = "$env:SystemDrive\PowerShield\Logs"
$Script:LogFile = "$Script:Dir\PowerShield-$Script:Stamp.log"
$Script:ReportFile = "$Script:Dir\PowerShield-Report-$Script:Stamp.html"
$Script:ChangeFile = "$Script:Dir\PowerShield-Changes-$Script:Stamp.csv"
$Script:Results = @()
$Script:Count = @{ PASS = 0; FAIL = 0; WARN = 0; SKIP = 0 }
$Script:Section = ''

# ---- what is printed also goes to the log
function Write-Line { param([string]$Text, [string]$Color)
    Write-Host $Text -ForegroundColor $Color
    $Text | Out-File -Append -FilePath $Script:LogFile -Encoding UTF8
}

function Add-Result { param([string]$Status, [string]$Message)
    $Script:Count[$Status]++
    $Script:Results += [PSCustomObject]@{ Module = $Script:Section; Status = $Status; Message = $Message }
    $colors = @{ PASS = 'Green'; FAIL = 'Red'; WARN = 'Yellow'; SKIP = 'DarkGray' }
    Write-Line "  [$Status] $Message" $colors[$Status]
}

function Log-Pass { param([string]$Message) Add-Result 'PASS' $Message }
function Log-Fail { param([string]$Message) Add-Result 'FAIL' $Message }
function Log-Warn { param([string]$Message) Add-Result 'WARN' $Message }
function Log-Skip { param([string]$Message) Add-Result 'SKIP' $Message }
function Log-Info { param([string]$Message) Write-Line "  [INFO] $Message" 'Cyan' }

function Log-Section { param([string]$Number, [string]$Name, [string]$Source)
    $Script:Section = $Name
    Write-Host ''
    Write-Line "$Number. $Name, $Source" 'White'
}

function Show-Value { param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return 'not set' }
    return "$Value"
}

# True when PowerShield may change the server. A dry run says that there is a fix and leaves it.
function Test-CanFix {
    if ($DryRun) {
        Log-Info '     -Fix would change this'
        return $false
    }
    return (-not $Audit)
}

# Writes down what a setting was before it changed, so that it can be put back by hand.
function Save-Change { param([string]$Setting, $Before, $After)
    [PSCustomObject]@{ Setting = $Setting; Before = (Show-Value $Before); After = (Show-Value $After) } |
        Export-Csv -Path $Script:ChangeFile -Append -NoTypeInformation -Encoding UTF8
}

# Says that a setting was changed when it reads back as wanted, and otherwise that it was not. A group policy can hold
# a setting, and a command that fails stays quiet here.
function Confirm-Change { param([bool]$Done, [string]$Setting, $Before, $After, [string]$What)
    if ($Done) {
        Save-Change $Setting $Before $After
        Log-Info "     Changed: $What"
    } else {
        Log-Info "     Could not change: $What"
    }
}

# A registry value, or $null when the key or the value is not there. The .NET call also reads the keys of the
# ciphers, whose names hold a slash that the registry provider takes for a path.
function Get-Reg { param([string]$Path, [string]$Name)
    return [Microsoft.Win32.Registry]::GetValue($Path.Replace('HKLM:', 'HKEY_LOCAL_MACHINE'), $Name, $null)
}

# SetValue makes a key that is missing and leaves the other values of a key that exists. New-Item -Force must not
# be used here: it empties a key that exists, and one of these keys is Control\Lsa.
function Set-Reg { param([string]$Path, [string]$Name, $Value, [string]$What, [string]$Kind = 'DWord')
    $before = Get-Reg $Path $Name
    [Microsoft.Win32.Registry]::SetValue($Path.Replace('HKLM:', 'HKEY_LOCAL_MACHINE'), $Name, $Value, [Microsoft.Win32.RegistryValueKind]$Kind)
    Confirm-Change ("$(Get-Reg $Path $Name)" -eq "$Value") "$Path\$Name" $before $Value $What
}

# ---- 1. Account policies, CIS 1.1 to 1.2
function Invoke-AccountPolicies {
    Log-Section '1' 'Account policies' 'CIS 1.1 to 1.2'

    $file = "$env:TEMP\powershield-policy.cfg"
    secedit /export /cfg $file /quiet | Out-Null
    $policy = @{}
    foreach ($line in (Get-Content $file)) {
        if ($line -match '^\s*(\w+)\s*=\s*(.*?)\s*$') { $policy[$Matches[1]] = $Matches[2] }
    }
    Remove-Item $file -Force

    $val = $policy['PasswordHistorySize']
    if ([int]$val -ge 24) { Log-Pass "CIS 1.1.1: Password history: $val" }
    else { Log-Fail "CIS 1.1.1: Password history: $(Show-Value $val) (should be 24 or more)" }

    $val = $policy['MaximumPasswordAge']
    if ([int]$val -le 365 -and [int]$val -gt 0) { Log-Pass "CIS 1.1.2: Maximum password age: $val days" }
    else { Log-Fail "CIS 1.1.2: Maximum password age: $(Show-Value $val) (should be 1 to 365 days)" }

    $val = $policy['MinimumPasswordAge']
    if ([int]$val -ge 1) { Log-Pass "CIS 1.1.3: Minimum password age: $val days" }
    else { Log-Fail "CIS 1.1.3: Minimum password age: $(Show-Value $val) (should be 1 day or more)" }

    $val = $policy['MinimumPasswordLength']
    if ([int]$val -ge 14) { Log-Pass "CIS 1.1.4: Minimum password length: $val" }
    else { Log-Fail "CIS 1.1.4: Minimum password length: $(Show-Value $val) (should be 14 or more)" }

    $val = $policy['PasswordComplexity']
    if ([int]$val -eq 1) { Log-Pass 'CIS 1.1.5: Password complexity: on' }
    else { Log-Fail 'CIS 1.1.5: Password complexity: off' }

    $val = $policy['ClearTextPassword']
    if ([int]$val -eq 0) { Log-Pass 'CIS 1.1.7: Reversible encryption of passwords: off' }
    else { Log-Fail 'CIS 1.1.7: Reversible encryption of passwords: on (critical)' }

    $val = $policy['LockoutDuration']
    if ([int]$val -ge 15) { Log-Pass "CIS 1.2.1: Lockout duration: $val minutes" }
    else { Log-Fail "CIS 1.2.1: Lockout duration: $(Show-Value $val) (should be 15 minutes or more)" }

    $val = $policy['LockoutBadCount']
    if ([int]$val -ge 1 -and [int]$val -le 5) { Log-Pass "CIS 1.2.2: Lockout threshold: $val" }
    else { Log-Fail "CIS 1.2.2: Lockout threshold: $(Show-Value $val) (should be 1 to 5)" }

    $val = $policy['ResetLockoutCount']
    if ([int]$val -ge 15) { Log-Pass "CIS 1.2.4: Lockout counter resets after: $val minutes" }
    else { Log-Fail "CIS 1.2.4: Lockout counter resets after: $(Show-Value $val) (should be 15 minutes or more)" }
}

# ---- 2. Local policies, CIS 2.3
function Invoke-LocalPolicies {
    Log-Section '2' 'Local policies' 'CIS 2.3'

    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $system = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'

    # the built-in accounts are found by the end of their SID, because both may have been renamed. A domain controller
    # has none of its own
    $accounts = if ((Get-CimInstance Win32_OperatingSystem).ProductType -ne 2) { Get-LocalUser }
    $admin = $accounts | Where-Object { $_.SID.Value -like 'S-1-5-*-500' } | Select-Object -First 1
    if (-not $admin) { Log-Skip 'Practice: Built-in Administrator: not on this server' }
    elseif (-not $admin.Enabled) { Log-Pass 'Practice: Built-in Administrator: disabled' }
    else { Log-Warn 'Practice: Built-in Administrator: enabled' }

    $guest = $accounts | Where-Object { $_.SID.Value -like 'S-1-5-*-501' } | Select-Object -First 1
    if (-not $guest) { Log-Skip 'CIS 2.3.1.1: Guest account: not on this server' }
    elseif (-not $guest.Enabled) { Log-Pass 'CIS 2.3.1.1: Guest account: disabled' }
    else { Log-Fail 'CIS 2.3.1.1: Guest account: enabled' }

    if ((Get-Reg $lsa 'LimitBlankPasswordUse') -eq 1) { Log-Pass 'CIS 2.3.1.2: Blank passwords only at the console: on' }
    else { Log-Fail 'CIS 2.3.1.2: Blank passwords only at the console: not set' }

    if ((Get-Reg $system 'DontDisplayLastUserName') -eq 1) { Log-Pass 'CIS 2.3.7.2: Last user name hidden at sign-in: on' }
    else { Log-Fail 'CIS 2.3.7.2: Last user name hidden at sign-in: off' }

    $val = Get-Reg $system 'InactivityTimeoutSecs'
    if ([int]$val -gt 0 -and [int]$val -le 900) { Log-Pass "CIS 2.3.7.3: Lock after inactivity: $val seconds" }
    else { Log-Fail "CIS 2.3.7.3: Lock after inactivity: $(Show-Value $val) (should be 900 seconds or less)" }

    if ((Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'RequireSecuritySignature') -eq 1) { Log-Pass 'CIS 2.3.8.1: SMB client signing: required' }
    else { Log-Fail 'CIS 2.3.8.1: SMB client signing: not required' }

    if ((Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'RequireSecuritySignature') -eq 1) { Log-Pass 'CIS 2.3.9.2: SMB server signing: required' }
    else { Log-Fail 'CIS 2.3.9.2: SMB server signing: not required' }

    if ((Get-Reg $lsa 'RestrictAnonymousSAM') -eq 1) { Log-Pass 'CIS 2.3.10.2: Anonymous listing of accounts: blocked' }
    else { Log-Fail 'CIS 2.3.10.2: Anonymous listing of accounts: allowed' }

    $val = Get-Reg $lsa 'LmCompatibilityLevel'
    if ([int]$val -ge 5) { Log-Pass "CIS 2.3.11.7: LAN Manager level: $val (NTLMv2 only)" }
    else { Log-Fail "CIS 2.3.11.7: LAN Manager level: $(Show-Value $val) (should be 5, NTLMv2 only)" }

    if ((Get-Reg $system 'FilterAdministratorToken') -eq 1) { Log-Pass 'CIS 2.3.17.1: UAC for the built-in Administrator: on' }
    else { Log-Warn 'CIS 2.3.17.1: UAC for the built-in Administrator: not set' }

    if ((Get-Reg $system 'EnableInstallerDetection') -eq 1) { Log-Pass 'CIS 2.3.17.4: UAC asks before an installer runs: on' }
    else { Log-Fail 'CIS 2.3.17.4: UAC asks before an installer runs: off' }

    if ((Get-Reg $system 'EnableLUA') -eq 1) { Log-Pass 'CIS 2.3.17.6: UAC: on' }
    else { Log-Fail 'CIS 2.3.17.6: UAC: off (critical)' }
}

# ---- 3. Audit policy, CIS 17
function Invoke-AuditPolicy {
    Log-Section '3' 'Audit policy' 'CIS 17'

    $wanted = [ordered]@{
        'Credential Validation'        = '17.1.1', 'Success and Failure'
        'Security Group Management'    = '17.2.5', 'Success'
        'User Account Management'      = '17.2.6', 'Success and Failure'
        'Process Creation'             = '17.3.2', 'Success'
        'Account Lockout'              = '17.5.1', 'Failure'
        'Logoff'                       = '17.5.3', 'Success'
        'Logon'                        = '17.5.4', 'Success and Failure'
        'Special Logon'                = '17.5.6', 'Success'
        'Removable Storage'            = '17.6.4', 'Success and Failure'
        'Audit Policy Change'          = '17.7.1', 'Success'
        'Authentication Policy Change' = '17.7.2', 'Success'
        'Sensitive Privilege Use'      = '17.8.1', 'Success and Failure'
        'Security State Change'        = '17.9.3', 'Success'
        'Security System Extension'    = '17.9.4', 'Success'
        'System Integrity'             = '17.9.5', 'Success and Failure'
    }

    # auditpol prints a category at the margin and its settings two spaces in, name first and value after a gap
    $now = @{}
    foreach ($line in (auditpol /get /category:*)) {
        if ($line -match '^\s{2}(\S.*?)\s{2,}(\S.*?)\s*$') { $now[$Matches[1]] = $Matches[2] }
    }

    foreach ($name in $wanted.Keys) {
        $id, $want = $wanted[$name]
        $have = $now[$name]
        if ($have -and $have -match $want) { Log-Pass "CIS ${id}: ${name}: $have" }
        else { Log-Fail "CIS ${id}: ${name}: $(Show-Value $have) (should be $want)" }
    }
}

# ---- 4. Windows Firewall, CIS 9
function Invoke-Firewall {
    Log-Section '4' 'Windows Firewall' 'CIS 9'

    $sections = [ordered]@{ 'Domain' = '9.1'; 'Private' = '9.2'; 'Public' = '9.3' }
    foreach ($name in $sections.Keys) {
        $id = $sections[$name]
        # the active store holds what is in force; the local one says NotConfigured for every default
        $fw = Get-NetFirewallProfile -Name $name -PolicyStore ActiveStore

        if ("$($fw.Enabled)" -eq 'True') { Log-Pass "CIS ${id}: $name profile: on" }
        else {
            Log-Fail "CIS ${id}: $name profile: off (critical)"
            if (Test-CanFix) {
                Set-NetFirewallProfile -Name $name -Enabled True
                $now = (Get-NetFirewallProfile -Name $name -PolicyStore ActiveStore).Enabled
                Confirm-Change ("$now" -eq 'True') "Firewall, $name profile" $fw.Enabled 'True' "$name profile is on"
            }
        }

        if ("$($fw.DefaultInboundAction)" -eq 'Block') { Log-Pass "CIS ${id}: $name inbound by default: Block" }
        else { Log-Fail "CIS ${id}: $name inbound by default: $(Show-Value $fw.DefaultInboundAction) (should be Block)" }

        if ("$($fw.DefaultOutboundAction)" -eq 'Allow') { Log-Pass "Practice: $name outbound by default: Allow" }
        else { Log-Warn "Practice: $name outbound by default: $(Show-Value $fw.DefaultOutboundAction)" }

        if ("$($fw.LogBlocked)" -eq 'True') { Log-Pass "CIS ${id}: $name log of dropped packets: on" }
        else { Log-Warn "CIS ${id}: $name log of dropped packets: off" }
    }
}

# ---- 5. Microsoft Defender and exploit protection, CIS 18.10.42
function Invoke-Defender {
    Log-Section '5' 'Microsoft Defender' 'CIS 18.10.42'

    $mp = Get-MpPreference
    if ($mp) {
        if (-not $mp.DisableRealtimeMonitoring) { Log-Pass 'CIS 18.10.42.10.3: Real-time protection: on' }
        else { Log-Fail 'CIS 18.10.42.10.3: Real-time protection: off (critical)' }

        if (-not $mp.DisableBehaviorMonitoring) { Log-Pass 'CIS 18.10.42.10.4: Behavior monitoring: on' }
        else { Log-Fail 'CIS 18.10.42.10.4: Behavior monitoring: off' }

        if ([int]$mp.PUAProtection -eq 1) { Log-Pass 'CIS 18.10.42: Unwanted applications: blocked' }
        else { Log-Warn 'CIS 18.10.42: Unwanted applications: not blocked' }

        if (-not $mp.DisableIOAVProtection) { Log-Pass 'CIS 18.10.42.10.2: Scan of downloads: on' }
        else { Log-Fail 'CIS 18.10.42.10.2: Scan of downloads: off' }

        if ([int]$mp.MAPSReporting -ge 2) { Log-Pass 'CIS 18.10.42.5.2: Cloud protection: advanced' }
        else { Log-Warn "CIS 18.10.42.5.2: Cloud protection: level $(Show-Value $mp.MAPSReporting)" }

        switch ([int]$mp.SubmitSamplesConsent) {
            1 { Log-Pass 'Microsoft: Sample submission: safe samples are sent' }
            3 { Log-Pass 'Microsoft: Sample submission: all samples are sent' }
            2 { Log-Warn 'Microsoft: Sample submission: never' }
            default { Log-Warn 'Microsoft: Sample submission: asks each time' }
        }

        $status = Get-MpComputerStatus
        if ($status) {
            $age = [int]$status.AntivirusSignatureAge
            if ($age -le 1) { Log-Pass "Practice: Defender signatures: $age days old" }
            elseif ($age -le 7) { Log-Warn "Practice: Defender signatures: $age days old" }
            else { Log-Fail "Practice: Defender signatures: $age days old" }
        }
    } else {
        Log-Warn 'CIS 18.10.42: Microsoft Defender does not answer on this server'
    }

    $val = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' 'MoveImages'
    if ($null -eq $val -or [int]$val -ne 0) { Log-Pass 'Practice: Address space randomisation: on' }
    else { Log-Fail 'Practice: Address space randomisation: off' }

    # a group policy writes to the second place
    $vbs = @('HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard') |
        ForEach-Object { Get-Reg $_ 'EnableVirtualizationBasedSecurity' }
    if ($vbs -contains 1) { Log-Pass 'CIS 18.9.5.1: Virtualization-based security, which Credential Guard needs: on' }
    else { Log-Warn 'CIS 18.9.5.1: Virtualization-based security, which Credential Guard needs: not set' }
}

# ---- 6. Network, CIS 18.4, 18.6 and 18.10
function Invoke-NetworkSecurity {
    Log-Section '6' 'Network' 'CIS 18.4, 18.6 and 18.10'

    $smb = Get-SmbServerConfiguration
    if (-not $smb) { Log-Skip 'CIS 18.4.3: SMBv1: this server has no file sharing' }
    elseif (-not $smb.EnableSMB1Protocol) { Log-Pass 'CIS 18.4.3: SMBv1: off' }
    else {
        Log-Fail 'CIS 18.4.3: SMBv1: on (critical)'
        if (Test-CanFix) {
            Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
            Confirm-Change (-not (Get-SmbServerConfiguration).EnableSMB1Protocol) 'SMB server, EnableSMB1Protocol' 'True' 'False' 'SMBv1 is off'
        }
    }

    if ($smb.EncryptData) { Log-Pass 'Practice: SMB encryption: on' }
    else { Log-Warn 'Practice: SMB encryption: off' }

    $winrm = Get-Service WinRM
    if ("$($winrm.Status)" -ne 'Running') { Log-Pass 'CIS 18.10.90.2.2: WinRM: not running' }
    else { Log-Warn 'CIS 18.10.90.2.2: WinRM: running, make sure it answers on HTTPS only' }

    $dns = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
    $val = Get-Reg $dns 'EnableMulticast'
    if ($null -ne $val -and [int]$val -eq 0) { Log-Pass 'CIS 18.6.4.4: LLMNR: off' }
    else {
        Log-Fail 'CIS 18.6.4.4: LLMNR: on, and names can be poisoned'
        if (Test-CanFix) { Set-Reg $dns 'EnableMulticast' 0 'LLMNR is off' }
    }

    $open = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' | Where-Object { $_.TcpipNetbiosOptions -ne 2 })
    if ($open.Count -eq 0) { Log-Pass 'Practice: NetBIOS over TCP/IP: off on every adapter' }
    else { Log-Warn "Practice: NetBIOS over TCP/IP: on for $($open.Count) adapters" }

    $val = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' 'DisabledComponents'
    # level 2 of the benchmark. Microsoft advises against it: some parts of Windows need IPv6
    if ([int]$val -eq 255) { Log-Pass 'CIS 18.6.19.2.1: IPv6: off' }
    else { Log-Warn 'CIS 18.6.19.2.1: IPv6: on, filter it as you filter IPv4' }

    # a group policy goes before the setting of the server itself
    $server = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $off = Get-Reg $policy 'fDenyTSConnections'
    if ($null -eq $off) { $off = Get-Reg $server 'fDenyTSConnections' }
    $nla = Get-Reg $policy 'UserAuthentication'
    if ($null -eq $nla) { $nla = Get-Reg "$server\WinStations\RDP-Tcp" 'UserAuthentication' }
    if ($off -eq 1) { Log-Pass 'Practice: Remote Desktop: off' }
    else {
        Log-Warn 'Practice: Remote Desktop: on'
        if ($nla -eq 1) { Log-Pass 'CIS 18.10.57.3.9.4: Remote Desktop asks for the user first (NLA): on' }
        else { Log-Fail 'CIS 18.10.57.3.9.4: Remote Desktop asks for the user first (NLA): off (critical)' }
    }
}

# ---- 7. Services, from section 5 of the CIS Benchmark for Windows clients. The one for servers names the Print Spooler
# alone, which is in the last module
function Invoke-Services {
    Log-Section '7' 'Services' 'CIS for clients, 5'

    $list = [ordered]@{
        'Browser'        = 'Computer Browser'
        'IISADMIN'       = 'IIS Admin Service'
        'irmon'          = 'Infrared Monitor'
        'SharedAccess'   = 'Internet Connection Sharing'
        'LxssManager'    = 'Windows Subsystem for Linux'
        'FTPSVC'         = 'FTP Publishing Service'
        'RpcLocator'     = 'Remote Procedure Call Locator'
        'RemoteAccess'   = 'Routing and Remote Access'
        'simptcp'        = 'Simple TCP/IP Services'
        'SNMP'           = 'SNMP Service'
        'sacsvr'         = 'Special Administration Console Helper'
        'SSDPSRV'        = 'SSDP Discovery'
        'upnphost'       = 'UPnP Device Host'
        'WMSvc'          = 'Web Management Service'
        'WMPNetworkSvc'  = 'Windows Media Player Network Sharing'
        'icssvc'         = 'Windows Mobile Hotspot'
        'W3SVC'          = 'World Wide Web Publishing'
        'XboxGipSvc'     = 'Xbox Accessory Management'
        'XblAuthManager' = 'Xbox Live Auth Manager'
        'XblGameSave'    = 'Xbox Live Game Save'
    }

    foreach ($name in $list.Keys) {
        $what = $list[$name]
        $service = Get-Service -Name $name
        if (-not $service) { Log-Pass "CIS for clients: ${what}: not installed" }
        elseif ("$($service.Status)" -eq 'Running') {
            Log-Fail "CIS for clients: ${what}: running"
            if (Test-CanFix) {
                $before = $service.StartType
                $with = @($service.DependentServices | Where-Object { "$($_.Status)" -eq 'Running' })    # -Force stops these as well
                Stop-Service -Name $name -Force
                Set-Service -Name $name -StartupType Disabled
                $now = Get-Service -Name $name
                $state = "$($now.Status), $($now.StartType)"
                Confirm-Change ("$($now.Status)" -ne 'Running') "Service, $name" "Running, $before" $state "${what}: $state"
                foreach ($d in $with) {
                    Confirm-Change ("$((Get-Service -Name $d.Name).Status)" -eq 'Stopped') "Service, $($d.Name)" 'Running' 'Stopped' "$($d.DisplayName) stopped with it"
                }
            }
        }
        elseif ("$($service.StartType)" -eq 'Disabled') { Log-Pass "CIS for clients: ${what}: disabled" }
        else { Log-Warn "CIS for clients: ${what}: stopped, starts $($service.StartType)" }
    }
}

# ---- 8. Registry, most of it CIS 18
function Invoke-RegistryHardening {
    Log-Section '8' 'Registry' 'CIS 18'

    $policies = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows'
    $checks = @(
        @{ Id = 'CIS 18.10.82'; Path = "$policies\Installer"; Name = 'AlwaysInstallElevated'; Want = 0; What = 'Installers always run as administrator' },
        @{ Id = 'CIS 18.10.90.1.1'; Path = "$policies\WinRM\Client"; Name = 'AllowBasic'; Want = 0; What = 'WinRM client, basic sign-in' },
        @{ Id = 'CIS 18.10.90.1.2'; Path = "$policies\WinRM\Client"; Name = 'AllowUnencryptedTraffic'; Want = 0; What = 'WinRM client, traffic in the clear' },
        @{ Id = 'CIS 18.10.90.2.1'; Path = "$policies\WinRM\Service"; Name = 'AllowBasic'; Want = 0; What = 'WinRM service, basic sign-in' },
        @{ Id = 'CIS 18.10.90.2.3'; Path = "$policies\WinRM\Service"; Name = 'AllowUnencryptedTraffic'; Want = 0; What = 'WinRM service, traffic in the clear' },
        @{ Id = 'CIS 9.1.1'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile'; Name = 'EnableFirewall'; Want = 1; What = 'Domain firewall held on by policy' },
        @{ Id = 'CIS 18.9.27.2'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'RunAsPPL'; Want = 1; What = 'LSA protection' },
        @{ Id = 'CIS 18.4'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'; Name = 'UseLogonCredential'; Want = 0; What = 'WDigest keeps passwords in memory' },
        @{ Id = 'CIS 2.3.17.2'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'ConsentPromptBehaviorAdmin'; Want = 2; Also = 1; What = 'UAC prompt for administrators' },
        @{ Id = 'CIS 18.10.88.1'; Path = "$policies\PowerShell\ScriptBlockLogging"; Name = 'EnableScriptBlockLogging'; Want = 1; What = 'PowerShell script block logging' },
        @{ Id = 'CIS 18.10.88.2'; Path = "$policies\PowerShell\Transcription"; Name = 'EnableTranscripting'; Want = 1; What = 'PowerShell transcripts' },
        @{ Id = 'CIS 18.9.4.2'; Path = "$policies\CredentialsDelegation"; Name = 'AllowProtectedCreds'; Want = 1; What = 'Remote Credential Guard' },
        @{ Id = 'CIS 18.4.5'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel'; Name = 'DisableExceptionChainValidation'; Want = 0; What = 'Exception chain validation (SEHOP) switched off' },
        @{ Id = 'CIS 18.5.1'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; Name = 'AutoAdminLogon'; Want = '0'; What = 'Automatic sign-in'; Kind = 'String' }
    )

    foreach ($c in $checks) {
        $val = Get-Reg $c.Path $c.Name
        $kind = if ($c.Kind) { $c.Kind } else { 'DWord' }
        # Also is a stricter value, which stays as it is
        if ($null -ne $val -and ("$val" -eq "$($c.Want)" -or ($null -ne $c.Also -and "$val" -eq "$($c.Also)"))) {
            Log-Pass "$($c.Id): $($c.What): $val"
            continue
        }
        if ($null -eq $val) { Log-Warn "$($c.Id): $($c.What): not set (should be $($c.Want))" }
        else { Log-Fail "$($c.Id): $($c.What): $val (should be $($c.Want))" }
        if (Test-CanFix) {
            Set-Reg $c.Path $c.Name $c.Want "$($c.Name) is $($c.Want)" $kind
            # Windows copies this one to the firmware at the next start, and the registry alone does not take it back
            if ($c.Name -eq 'RunAsPPL' -and (Confirm-SecureBootUEFI)) { Log-Info '     With Secure Boot this value also goes to the firmware. Taking it back needs the opt-out tool of Microsoft' }
        }
    }
}

# ---- 9. Event logs, CIS 18.10.26
function Invoke-EventLogs {
    Log-Section '9' 'Event logs' 'CIS 18.10.26'

    $sizes = [ordered]@{ 'Application' = '18.10.26.1.2', 32768; 'Security' = '18.10.26.2.2', 196608; 'System' = '18.10.26.4.2', 32768; 'Setup' = '18.10.26.3.2', 32768 }
    foreach ($name in $sizes.Keys) {
        $id, $want = $sizes[$name]
        $log = Get-WinEvent -ListLog $name
        if (-not $log) { Log-Skip "CIS ${id}: $name log: not on this server"; continue }
        $have = [math]::Round($log.MaximumSizeInBytes / 1024)
        if ($have -ge $want) { Log-Pass "CIS ${id}: $name log: $have KB" }
        else {
            Log-Fail "CIS ${id}: $name log: $have KB (should be $want KB or more)"
            if (Test-CanFix) {
                wevtutil sl $name "/ms:$($want * 1024)"
                $now = (Get-WinEvent -ListLog $name).MaximumSizeInBytes / 1024
                Confirm-Change ($now -ge $want) "Event log, $name, KB" $have $want "the $name log holds $want KB"
            }
        }
    }

    $sysmon = Get-Service -Name 'Sysmon*' | Select-Object -First 1
    if ($sysmon -and "$($sysmon.Status)" -eq 'Running') { Log-Pass 'Practice: Sysmon: running' }
    else { Log-Warn 'Practice: Sysmon: not running' }

    if ((Get-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' 'EnableModuleLogging') -eq 1) { Log-Pass 'Practice: PowerShell module logging: on' }
    else { Log-Warn 'Practice: PowerShell module logging: not set' }
}

# ---- 10. TLS and ciphers, NIST SP 800-52 revision 2
function Invoke-TLSCrypto {
    Log-Section '10' 'TLS and ciphers' 'NIST SP 800-52'

    $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'

    foreach ($proto in @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1')) {
        $val = Get-Reg "$base\Protocols\$proto\Server" 'Enabled'
        # with nothing set, Windows Server 2019 and 2022 refuse SSL and still accept TLS 1.0 and 1.1
        if ($null -ne $val -and [int]$val -eq 0) { Log-Pass "NIST: $proto for servers: off" }
        elseif ($null -eq $val -and $proto -like 'SSL*') { Log-Pass "NIST: $proto for servers: off by default" }
        else {
            $state = if ($null -eq $val) { 'on by default' } else { 'on' }
            Log-Fail "NIST: $proto for servers: $state"
            if (Test-CanFix) {
                Set-Reg "$base\Protocols\$proto\Server" 'Enabled' 0 "$proto for servers is off after a restart"
                Set-Reg "$base\Protocols\$proto\Server" 'DisabledByDefault' 1 "$proto is not offered"
            }
        }
    }

    $val = Get-Reg "$base\Protocols\TLS 1.2\Server" 'Enabled'
    if ($null -eq $val -or [int]$val -ne 0) { Log-Pass 'NIST: TLS 1.2 for servers: on' }
    else { Log-Fail 'NIST: TLS 1.2 for servers: off (critical)' }

    $val = Get-Reg "$base\Protocols\TLS 1.3\Server" 'Enabled'
    $build = [Environment]::OSVersion.Version.Build
    if ($build -lt 20348) { Log-Warn 'NIST: TLS 1.3 for servers: this release does not have it' }
    elseif ($null -eq $val -or [int]$val -ne 0) { Log-Pass 'NIST: TLS 1.3 for servers: on' }
    else { Log-Warn 'NIST: TLS 1.3 for servers: off' }

    foreach ($cipher in @('RC4 128/128', 'RC4 56/128', 'RC4 40/128', 'DES 56/56', 'Triple DES 168', 'NULL')) {
        $val = Get-Reg "$base\Ciphers\$cipher" 'Enabled'
        if ($null -eq $val) { Log-Warn "NIST: Cipher ${cipher}: not switched off" }
        elseif ([int]$val -eq 0) { Log-Pass "NIST: Cipher ${cipher}: off" }
        else { Log-Fail "NIST: Cipher ${cipher}: on" }
    }
}

# ---- 11. Windows Update, CIS 18.10.94
function Invoke-WindowsUpdate {
    Log-Section '11' 'Windows Update' 'CIS 18.10.94'

    if ((Get-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate') -ne 1) { Log-Pass 'CIS 18.10.94.2.1: Automatic updates: not switched off' }
    else { Log-Fail 'CIS 18.10.94.2.1: Automatic updates: switched off' }

    $last = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
    if ($last) {
        $days = (New-TimeSpan -Start $last.InstalledOn -End (Get-Date)).Days
        if ($days -le 30) { Log-Pass "Practice: Last update installed: $days days ago" }
        elseif ($days -le 60) { Log-Warn "Practice: Last update installed: $days days ago" }
        else { Log-Fail "Practice: Last update installed: $days days ago" }
    } else {
        Log-Warn 'Practice: Last update installed: no record'
    }

    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { Log-Warn 'Practice: A restart is waiting to finish an update' }
    else { Log-Pass 'Practice: No restart is waiting' }
}

# ---- 12. Other settings
function Invoke-AdditionalHardening {
    Log-Section '12' 'Other settings' 'CIS and practice'

    $system = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $title = Get-Reg $system 'LegalNoticeCaption'
    $text = Get-Reg $system 'LegalNoticeText'
    if ($title -and $text) { Log-Pass 'CIS 2.3.7.4 and 2.3.7.5: Notice before sign-in: set' }
    else {
        Log-Fail 'CIS 2.3.7.4 and 2.3.7.5: Notice before sign-in: not set'
        if (Test-CanFix) {    # only what is empty, so that an approved text stays
            if (-not $title) { Set-Reg $system 'LegalNoticeCaption' 'Notice' 'the title of the notice' 'String' }
            if (-not $text) { Set-Reg $system 'LegalNoticeText' 'Authorized users only. Activity may be monitored.' 'the text of the notice' 'String' }
        }
    }

    $val = Get-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
    if ([int]$val -eq 255) { Log-Pass 'CIS 18.10.8.3: AutoPlay: off for every drive' }
    else { Log-Fail 'CIS 18.10.8.3: AutoPlay: not off for every drive' }

    $volume = Get-BitLockerVolume -MountPoint $env:SystemDrive
    if ("$($volume.ProtectionStatus)" -eq 'On') { Log-Pass 'Practice: BitLocker on the system drive: on' }
    else { Log-Warn 'Practice: BitLocker on the system drive: off' }

    $spooler = Get-Service -Name Spooler
    if ("$($spooler.Status)" -eq 'Running') { Log-Warn 'CIS 5: Print Spooler: running, stop it on a server that does not print' }
    else { Log-Pass 'CIS 5: Print Spooler: not running' }

    $val = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'AutoShareServer'
    if ($null -ne $val -and [int]$val -eq 0) { Log-Pass 'Practice: Administrative shares: off' }
    else { Log-Warn 'Practice: Administrative shares: on, which tools for management and backup may need' }

    $val = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' 'FeatureSettingsOverride'
    # the two lowest bits switch the protection against Spectre and Meltdown off
    if ($null -eq $val) { Log-Warn 'Microsoft: Processor flaws (Spectre, Meltdown): left to the default of the release' }
    elseif (([int]$val -band 3) -ne 0) { Log-Fail "Microsoft: Processor flaws (Spectre, Meltdown): protection switched off ($val)" }
    else { Log-Pass "Microsoft: Processor flaws (Spectre, Meltdown): set to $val" }

    $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544')
    if ($admins.Count -eq 0) { Log-Skip 'Practice: Members of Administrators: could not be read' }
    elseif ($admins.Count -le 2) { Log-Pass "Practice: Members of Administrators: $($admins.Count)" }
    else { Log-Warn "Practice: Members of Administrators: $($admins.Count), look at each of them" }
}

# ---- reports
function Get-Score {
    if ($Script:Results.Count -eq 0) { return 0 }
    return [math]::Round($Script:Count['PASS'] / $Script:Results.Count * 100)
}

function Export-Reports {
    $os = (Get-CimInstance Win32_OperatingSystem).Caption
    $words = @{ PASS = 'Passed'; FAIL = 'Failed'; WARN = 'Warning'; SKIP = 'Skipped' }

    $Script:Results | Export-Csv -Path "$Script:Dir\PowerShield-$Script:Stamp.csv" -NoTypeInformation -Encoding UTF8

    @{
        Metadata = @{
            Tool = 'PowerShield'; Version = $Script:Release; Hostname = $env:COMPUTERNAME; Domain = $env:USERDOMAIN; OS = $os
            RunDate = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); Profile = $Profile; Mode = $Script:Mode; RunBy = $env:USERNAME
        }
        Summary = @{
            TotalChecks = $Script:Results.Count; Passed = $Script:Count['PASS']; Failed = $Script:Count['FAIL']
            Warnings = $Script:Count['WARN']; Skipped = $Script:Count['SKIP']; Score = (Get-Score)
        }
        Results = $Script:Results
    } | ConvertTo-Json -Depth 5 | Out-File -FilePath "$Script:Dir\PowerShield-$Script:Stamp.json" -Encoding UTF8

    $rows = foreach ($r in $Script:Results) {
        "<tr><td>$($r.Module)</td><td class=""$($r.Status)"">$($words[$r.Status])</td><td>$([System.Net.WebUtility]::HtmlEncode($r.Message))</td></tr>"
    }
    $html = @"
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>PowerShield report, $env:COMPUTERNAME</title>
<style>
body{max-width:1040px;margin:0 auto;padding:40px 24px;background:#fff;color:#10233d;font:16px/1.6 'Segoe UI',system-ui,sans-serif}
h1{margin:0 0 4px;font-size:28px}h2{margin:36px 0 12px;font-size:19px}p{margin:0;color:#4d5f77}
dl{display:grid;grid-template-columns:repeat(6,1fr);margin:28px 0 0;border:1px solid #cbd7e6}
dl div{padding:12px 16px;border-inline-end:1px solid #cbd7e6}dl div:last-child{border:0}dt{color:#4d5f77;font-size:14px}dd{margin:0;font-size:24px;font-weight:600}
table{width:100%;border-collapse:collapse;font-size:15px}td{padding:8px 16px 8px 0;border-top:1px solid #cbd7e6;vertical-align:top}td:first-child{width:22%;color:#4d5f77}td:nth-child(2){width:11%;font-weight:600}
.PASS{color:#1d6b3c}.FAIL{color:#a8201a}.WARN{color:#855600}.SKIP{color:#4d5f77}
</style></head>
<body><h1>PowerShield report</h1>
<p>$env:COMPUTERNAME, $os, profile $Profile, $Script:Mode, $(Get-Date)</p>
<dl><div><dt>Passed</dt><dd class="PASS">$($Script:Count['PASS'])</dd></div><div><dt>Failed</dt><dd class="FAIL">$($Script:Count['FAIL'])</dd></div>
<div><dt>Warnings</dt><dd class="WARN">$($Script:Count['WARN'])</dd></div><div><dt>Skipped</dt><dd>$($Script:Count['SKIP'])</dd></div>
<div><dt>Checks</dt><dd>$($Script:Results.Count)</dd></div><div><dt>Passed, of all</dt><dd>$(Get-Score)%</dd></div></dl>
<h2>Every check</h2>
<table>$($rows -join "`n")</table>
</body></html>
"@
    $html | Out-File -FilePath $Script:ReportFile -Encoding UTF8
}

function Show-Summary {
    $first = @($Script:Results | Where-Object { $_.Status -eq 'FAIL' -and $_.Message -like '*(critical)' })
    if ($first.Count -gt 0) {
        Write-Host ''
        Write-Host 'Look at these first' -ForegroundColor White
        foreach ($r in $first) { Write-Host "  $($r.Message)" -ForegroundColor Red }
    }
    Write-Host ''
    Write-Host 'Summary' -ForegroundColor White
    Write-Host "  Passed    $($Script:Count['PASS'])" -ForegroundColor Green
    Write-Host "  Failed    $($Script:Count['FAIL'])" -ForegroundColor Red
    Write-Host "  Warnings  $($Script:Count['WARN'])" -ForegroundColor Yellow
    Write-Host "  Skipped   $($Script:Count['SKIP'])"
    Write-Host "  Checks    $($Script:Results.Count), of which $(Get-Score)% passed"
    Write-Host ''
    Write-Host "  Log      $Script:LogFile"
    Write-Host "  Report   $Script:ReportFile, with the same results as CSV and JSON beside it"
    if (Test-Path $Script:ChangeFile) { Write-Host "  Changes  $Script:ChangeFile" }
    Write-Host ''
}

# ---- start
if ($Version) { Write-Host "PowerShield $Script:Release"; exit 0 }
if ($Help) {
    Write-Host @"
PowerShield $Script:Release, hardening checks for Windows Server 2019 and 2022

  -Audit         report only; this is what runs when no mode is given
  -DryRun        report, and say which findings -Fix would change
  -Fix           report and change what can be changed
  -Module LIST   only these modules, separated by commas: AccountPolicies, LocalPolicies,
                 AuditPolicy, Firewall, Defender, NetworkSecurity, Services,
                 RegistryHardening, EventLogs, TLSCrypto, WindowsUpdate, AdditionalHardening
  -Profile NAME  a label for the report: level1, level2 or stig; the checks stay the same
  -Version       print the version

  .\PowerShield.ps1 -Audit
  .\PowerShield.ps1 -DryRun -Module Firewall,TLSCrypto
"@
    exit 0
}

if (-not $Fix -and -not $DryRun) { $Audit = $true }
$Script:Mode = if ($Audit) { 'audit' } elseif ($DryRun) { 'dry run' } else { 'audit and fix' }

New-Item -ItemType Directory -Path $Script:Dir -Force | Out-Null
Write-Host ''
Write-Host "  PowerShield $Script:Release, hardening checks for Windows Server" -ForegroundColor White
Write-Host ''
Log-Info "Server: $env:COMPUTERNAME, $((Get-CimInstance Win32_OperatingSystem).Caption)"
Log-Info "Mode: $Script:Mode"

$modules = [ordered]@{
    'AccountPolicies'     = { Invoke-AccountPolicies }
    'LocalPolicies'       = { Invoke-LocalPolicies }
    'AuditPolicy'         = { Invoke-AuditPolicy }
    'Firewall'            = { Invoke-Firewall }
    'Defender'            = { Invoke-Defender }
    'NetworkSecurity'     = { Invoke-NetworkSecurity }
    'Services'            = { Invoke-Services }
    'RegistryHardening'   = { Invoke-RegistryHardening }
    'EventLogs'           = { Invoke-EventLogs }
    'TLSCrypto'           = { Invoke-TLSCrypto }
    'WindowsUpdate'       = { Invoke-WindowsUpdate }
    'AdditionalHardening' = { Invoke-AdditionalHardening }
}

# powershell.exe -File hands over A,B as one name, so it is taken apart here
$names = if ($Module) { @($Module -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @($modules.Keys) }
foreach ($name in $names) {
    if ($modules.Contains($name)) { & $modules[$name] }
    else { Log-Info "There is no module named $name" }
}

Export-Reports
Show-Summary
