// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is checked unless the settings say otherwise: where programs are named
//! that Windows starts by itself, and the switches that an attacker turns off.

/// Each as [`super::Pattern`] reads it.
pub const USUAL: &[&str] = &[
    // What starts when somebody signs in, or Windows does.
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\**",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\*:StubPath",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components\*:StubPath",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon:Shell|Userinit|Taskman|AppSetup|System|VmApplet|AutoAdminLogon",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager:BootExecute|SetupExecute|Execute|S0InitialCommand",
    r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot:AlternateShell",
    r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\*",
    r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\*",
    r"HKLM\SYSTEM\CurrentControlSet\Services\*:Type|ImagePath|ObjectName|FailureCommand",
    r"HKLM\SYSTEM\CurrentControlSet\Services\*\Parameters:ServiceDll|Application|AppParameters",
    // What is started or loaded in place of another program, or with it.
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\*:Debugger|GlobalFlag|VerifierDlls",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\*:Debugger|GlobalFlag|VerifierDlls",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\*:MonitorProcess|ReportingMode",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows:AppInit_DLLs|LoadAppInit_DLLs|RequireSignedAppInit_DLLs",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows:AppInit_DLLs|LoadAppInit_DLLs|RequireSignedAppInit_DLLs",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\*:Driver",
    r"HKLM\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order:ProviderOrder",
    r"HKLM\SOFTWARE\Microsoft\NetSh",
    r"HKLM\SOFTWARE\Microsoft\Command Processor:AutoRun",
    // How people sign in, and what becomes of their passwords.
    r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa:Authentication Packages|Security Packages|Notification Packages|RunAsPPL|LmCompatibilityLevel|NoLMHash|RestrictAnonymous|LimitBlankPasswordUse|DisableRestrictedAdmin|DisableDomainCreds",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\OSConfig:Security Packages",
    r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders:SecurityProviders",
    r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest:UseLogonCredential",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server:fDenyTSConnections|fSingleSessionPerUser",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp:UserAuthentication|SecurityLayer|PortNumber|InitialProgram",
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services:Shadow|fDenyTSConnections|UserAuthentication|SecurityLayer",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System:EnableLUA|ConsentPromptBehaviorAdmin|PromptOnSecureDesktop|LocalAccountTokenFilterPolicy|FilterAdministratorToken|Shell",
    r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters:SMB1|RequireSecuritySignature|NullSessionPipes|NullSessionShares|RestrictNullSessAccess",
    // Defender, the firewall, and what is written down.
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\**",
    r"HKLM\SOFTWARE\Microsoft\Windows Defender:DisableAntiSpyware|DisableAntiVirus",
    r"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection:DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableIOAVProtection|DisableOnAccessProtection|DisableScriptScanning",
    r"HKLM\SOFTWARE\Microsoft\Windows Defender\Features:TamperProtection",
    r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\**",
    r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\*:EnableFirewall|DoNotAllowExceptions|DefaultInboundAction",
    r"HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\*:EnableFirewall|DoNotAllowExceptions|DefaultInboundAction",
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\**",
    r"HKLM\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell:ExecutionPolicy",
    r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Security:File|MaxSize|Retention",
    r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog\System:File|MaxSize|Retention",
    // The same of each user who is signed in, and what makes a program of
    // Windows that asks nobody start another one.
    r"HKU\*\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKU\*\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKU\*\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"HKU\*\Software\Microsoft\Windows\CurrentVersion\Policies\System:Shell",
    r"HKU\*\Software\Microsoft\Windows NT\CurrentVersion\Winlogon:Shell|Userinit",
    r"HKU\*\Software\Microsoft\Windows NT\CurrentVersion\Windows:Load|Run",
    r"HKU\*\Software\Microsoft\Command Processor:AutoRun",
    r"HKU\*\Environment:UserInitMprLogonScript|COR_PROFILER_PATH|COR_ENABLE_PROFILING",
    r"HKU\*\Control Panel\Desktop:SCRNSAVE.EXE",
    r"HKU\*\Software\Classes\ms-settings\**",
    r"HKU\*\Software\Classes\mscfile\**",
    r"HKU\*\Software\Classes\exefile\**",
    r"HKU\*\Software\Classes\Folder\shell\open\command",
];
