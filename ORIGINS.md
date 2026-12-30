# Where the rules come from

All rules were written for this project with the help of an AI model, from general knowledge, the public ATT&CK descriptions, the documentation of the tools, and by looking at public attack recordings. No rule file, rule text or description was copied from another collection.

**What that does not mean.** Many ideas are common knowledge and are also found in other collections, for example that `vssadmin delete shadows` is a bad sign. Names of programs, registry keys, commands and web services are facts and are the same everywhere. So two rules can look alike without one being a copy. An AI model has also read public rule collections during its training. We cannot prove for every single pattern that none of them was in its memory.

**What we did about it.** Sigma and the SOCFortress rules were loaded only to compare, after the rules were written. A script compared every pattern and every text with both. No description is the same. In the first draft two lists were too close to Sigma, the names of pipes and of mining pools, and were written anew. For version 2 we looked at every rule with a pattern that shares 75% or more of its longer words with one rule elsewhere, 32 rules. 30 of them were written anew, in whole or in the part that was close, two share only names of folders and everyday words and stayed. We used the descriptions of ATT&CK, the documentation of Microsoft (wevtutil, bitsadmin, rundll32, audit events of Entra ID), Mimikatz and rclone where we could reach it, and otherwise general knowledge. Sigma stayed closed while writing. Most word lists became general conditions, for example any Office program that starts a Windows tool. What is still a list was shortened to what our recordings or ATT&CK name. One pattern was left out: stored sessions of remote tools in the registry. The new rules of version 3 came from looking at recordings we still missed and from general knowledge. Sigma was opened only afterwards, for this comparison.

**What is left.** 20 rules still share 75% or more of the longer words of a pattern with a rule elsewhere. Nearly all of these patterns have only five to ten such words, and the words are names of folders, registry keys, functions and programs of Windows. They are listed below so that everyone can judge. The folder list that all Windows rules share since version 3.1 is not counted here, it would only make the shares look smaller. The blocks from 119440 on repeat an earlier block at level 5 without its exception, so their words are the words of that block. The column "similar" names the nearest rule from 60% on.

| Rules | Shared words |
|---|---|
| 114680 to 114699 | defender, lsass, procexp, procmon, programdata, sysmon, taskmgr |
| 114760 to 114779 | defender, lsass, procexp, procmon, programdata, sysmon, taskmgr |
| 114940 to 114959 | amazon, ec2-windows, launch, module, programdata |
| 115260 to 115279 | downloads, local, perflogs, programdata, roaming |
| 115420 to 115439 | eqnedt32, excel, office, outlook, powerpnt, winword |
| 115520 to 115539 | conhost, dllhost, svchost, taskhostw, winlogon, wmiprvse |
| 115780 to 115799 | desktop, documents, false, intel, music, perflogs, pictures, programdata, syswow64, tasks, tracing, videos |
| 115840 to 115859 | admin, comspec, perflogs, programdata |
| 115880 to 115899 | explorer, onedrive, policies, rmdir, roaming, runonce |
| 115920 to 115939 | displayswitch, execution, image, magnify, narrator, options, sethc, utilman |
| 116240 to 116259 | channelaccess, channels, customsd, enabled, eventlog, start, winevt |
| 116260 to 116279 | allow, disable, false, remove |
| 116360 to 116379 | csrss, defender, image, loadlibrary, local, process, programdata, programs, servicing, softwaredistribution, sysmon, system, syswow64, tools, vmtoolsd, vmware, winsxs |
| 116900 to 116919 | discord, paste, pastebin, telegram |
| 117280 to 117299 | client, default, delete, remove-item, rmdir, server, terminal |
| 118840 to 118859 | authentication, security, strong, strongauthentication, update |
| 118880 to 118899 | account, admin, enable, password |
| 119460 to 119479 | brave, bravesoftware, chrome, desktop, discord, firefox, github, google, iexplore, local, mozilla, msedge, onedrive, opera, paste, pastebin, programs, roaming, telegram, vivaldi |
| 119620 to 119639 | authority, change, create, highest, onidle, onlogon, onstart, schtasks, system |
| 119680 to 119699 | cacls, grant, icacls, inheritance, remove, reset |

| Source | Licence | What is used |
|---|---|---|
| Wazuh 4.14.12, standard rules | GPL 2.0 | Nothing is copied. Our rules name the numbers and fields of Wazuh as parents |
| Sigma | Detection Rule License 1.1 | Nothing. Only for comparison |
| SOCFortress Wazuh rules | no licence file in the copy we saw | Nothing. Only for comparison |
| MITRE ATT&CK | free use with notice | Numbers of the techniques. (C) The MITRE Corporation. ATT&CK is a registered trademark of The MITRE Corporation |
| Public attack recordings | different | Only for testing. No recording or part of one is in this folder, all test events are invented |

**Tuned standard rules.** None is overwritten. The calm set works with children of the standard rules, so no text of Wazuh is in it.

| Rule numbers | What it finds | Origin | Similar rule elsewhere, share of common words |
|---|---|---|---|
| 114420 to 114439 | Memory of the password process LSASS is written to a file | own work | none above 60% |
| 114440 to 114459 | Registry hives with password hashes are saved to a file | own work | none above 60% |
| 114460 to 114479 | Copy of the domain password database NTDS.dit is made | own work | none above 60% |
| 114480 to 114499 | A shadow copy of a disk is created from a command line | own work | none above 60% |
| 114500 to 114519 | Known words of the password tool Mimikatz or a relative of it | own work | SOCFortress: rule 203244 (66%) |
| 114520 to 114539 | Kerberos attack tool is used, ticket requests or forged tickets | own work | Sigma: HackTool - Rubeus Execution - ScriptBlock (61%) |
| 114540 to 114559 | Service accounts are searched, preparation for Kerberoasting | own work | none above 60% |
| 114560 to 114579 | Saved browser passwords or cookies are read by a foreign program | own work | Sigma: Access To Browser Credential Files By Uncommon Applications - Security (71%) |
| 114580 to 114599 | Passwords are searched in files, group policies or the registry | own work | Sigma: Malicious PowerShell Commandlets - ScriptBlock (66%); Sigma: Malicious PowerShell Scripts - PoshModule (62%) |
| 114600 to 114619 | The Windows password vault is listed from the command line | own work | none above 60% |
| 114620 to 114639 | Directory replication rights are used by a normal account (DCSync) | own work | none above 60% |
| 114640 to 114659 | Kerberos service ticket with the weak RC4 cipher for a user account | own work | none above 60% |
| 114660 to 114679 | Kerberos login without pre authentication and with a weak cipher | own work | none above 60% |
| 114680 to 114699 | LSASS is opened with rights to read its memory by a program outside of the system folders | own work | Sigma: Potentially Suspicious AccessMask Requested From LSASS (77%) |
| 114760 to 114779 | Once an hour for each computer: LSASS is opened by a program that only has the name or folder of a known tool | own work | Sigma: Potentially Suspicious AccessMask Requested From LSASS (77%) |
| 114780 to 114799 | Again within an hour: LSASS is opened by a program that only has the name or folder of a known tool | own work | none above 60% |
| 114800 to 114819 | PowerShell starts with a hidden or encoded command | own work | none above 60% |
| 114820 to 114839 | PowerShell loads code from the network and runs it at once | own work | Sigma: Suspicious PowerShell In Registry Run Keys (66%) |
| 114840 to 114859 | PowerShell downloads a file or text | own work | Sigma: Usage Of Web Request Commands And Cmdlets - ScriptBlock (66%); Sigma: Suspicious Scripting in a WMI Consumer (60%) |
| 114860 to 114879 | Names of known PowerShell attack tools | own work | Sigma: PowerView PowerShell Cmdlets - ScriptBlock (65%) |
| 114880 to 114899 | The Windows script scanner AMSI is switched off | own work | none above 60% |
| 114900 to 114919 | Script calls low level Windows functions for injected code | own work | Sigma: WinAPI Function Calls Via PowerShell Scripts (62%) |
| 114920 to 114939 | Script unpacks hidden code out of base64 or compressed text | own work | Sigma: Potential POWERTRASH Script Execution (66%) |
| 114940 to 114959 | PowerShell with switches that hide it and skip its safety settings | own work | Sigma: Malicious PowerShell Commandlets - ScriptBlock (83%) |
| 114960 to 114979 | Script file out of a folder of a user is run | own work | none above 60% |
| 114980 to 114999 | Command line with typical camouflage | own work | none above 60% |
| 115000 to 115019 | PowerShell history is deleted or switched off | own work | Sigma: Clearing Windows Console History (66%) |
| 115020 to 115039 | Script asks the domain for computers, accounts or trusts | own work | none above 60% |
| 115040 to 115059 | Script reads the screen, clipboard, keyboard or microphone | own work | none above 60% |
| 115200 to 115219 | certutil fetches or unpacks a file | own work | none above 60% |
| 115220 to 115239 | mshta runs a page from the network or a script in the command line | own work | none above 60% |
| 115240 to 115259 | regsvr32 loads a script or a file from a user folder | own work | none above 60% |
| 115260 to 115279 | rundll32 is used to run script, a web address or a strange file | own work | Sigma: Suspicious Scheduled Task Update (100%); Sigma: Potentially Suspicious Rundll32 Activity (71%) |
| 115280 to 115299 | rundll32 or a similar system helper runs without any argument | own work | none above 60% |
| 115300 to 115319 | Build or install tool of .NET runs a file from a user folder | own work | Sigma: Suspicious Microsoft OneNote Child Process (66%) |
| 115320 to 115339 | msiexec installs from the network or runs a library | own work | none above 60% |
| 115340 to 115359 | Rarely used Windows helper starts another program | own work | none above 60% |
| 115360 to 115379 | WMI starts a program or loads a style sheet, here or on another computer | own work | Sigma: UNC2452 PowerShell Pattern (60%) |
| 115380 to 115399 | The WMI service starts a shell, or a command writes its output to a hidden share | own work | none above 60% |
| 115400 to 115419 | Remote program start through a COM object | own work | none above 60% |
| 115420 to 115439 | An Office program starts a Windows tool or a program of a user folder | own work | Sigma: Suspicious Binary In User Directory Spawned From Office Application (85%); Sigma: Suspicious Microsoft Office Child Process (66%) |
| 115440 to 115459 | A web, database or mail server program starts a shell | own work | none above 60% |
| 115460 to 115479 | A web page file is written by the web server or a shell | own work | none above 60% |
| 115480 to 115499 | Command line tool loads a file from the network into a user folder | own work | none above 60% |
| 115500 to 115519 | Program with a double or camouflaged file ending is started | own work | none above 60% |
| 115520 to 115539 | A Windows system program name runs from the wrong folder | own work | Sigma: Files With System Process Name In Unsuspected Locations (100%) |
| 115540 to 115559 | A Windows tool runs under another name or from a folder of a user | own work | none above 60% |
| 115180 to 115199 | PsExec or ProcDump runs under its own name, but not from a protected folder | own work | none above 60% |
| 115800 to 115819 | A scheduled task that runs a script tool or a file from a user folder is created | own work | Sigma: Schtasks Creation Or Modification With SYSTEM Privileges (71%); Sigma: Powershell Create Scheduled Task (66%) |
| 115820 to 115839 | A scheduled task is made from the command line with high rights or by an XML file | own work | Sigma: Suspicious Schtasks Schedule Types (64%) |
| 115840 to 115859 | A new service runs a shell, a script or a file from a user folder | own work | Sigma: Suspicious Modification Of Scheduled Tasks (80%); Sigma: Suspicious Scheduled Task Update (60%) |
| 115860 to 115879 | Service of a remote control tool such as PsExec | own work | none above 60% |
| 115880 to 115899 | Autostart entry points to a script tool or a file in a user folder | own work | Sigma: CurrentVersion Autorun Keys Modification (85%) |
| 115900 to 115919 | Rare autostart place in the registry is changed | own work | none above 60% |
| 115920 to 115939 | Help program of the login screen is replaced or used as a back door | own work | Sigma: Suspicious Debugger Registration Cmdline (80%); Sigma: Files With System Process Name In Unsuspected Locations (66%) |
| 115940 to 115959 | Permanent WMI event subscription that runs a program or script | own work | none above 60% |
| 115960 to 115979 | COM object of the current user points to a file in a user folder | own work | none above 60% |
| 115980 to 115999 | User account control is bypassed through a program with automatic elevation | own work | Sigma: Enabling COR Profiler Environment Variables (66%); Sigma: UAC Bypass via Sdclt (66%) |
| 116000 to 116019 | User account control is switched off | own work | Sigma: UAC Secure Desktop Prompt Disabled (60%) |
| 116020 to 116039 | An account is created or put into a group of administrators from the command line | own work | none above 60% |
| 116040 to 116059 | A server or browser is given a foreign module or extension | own work | none above 60% |
| 116200 to 116219 | Protection of Microsoft Defender is switched off or gets an exception | own work | SOCFortress: rule 203219 (66%) |
| 116220 to 116239 | Services or programs of protection, backup or databases are stopped in a row from a command line | own work | none above 60% |
| 116240 to 116259 | Windows event logs are cleared or switched off | own work | Sigma: Windows Event Log Access Tampering Via Registry (100%); Sigma: Disable Windows Event Logging Via Registry (80%); Sigma: Windows Event Auditing Disabled (66%) |
| 116260 to 116279 | Windows firewall is switched off or opened from the command line | own work | Sigma: Important Scheduled Task Deleted/Disabled (80%); Sigma: Firewall Disabled via Netsh.EXE (60%) |
| 116280 to 116299 | Security settings of Windows are changed in the registry | own work | Sigma: Registry Tampering Of Internal Tools Settings (68%) |
| 116300 to 116319 | Files are hidden or their rights are opened from the command line | own work | Sigma: File or Folder Permissions Modifications (66%) |
| 116320 to 116339 | Recovery is destroyed: shadow copies, backup catalog or boot repair | own work | Sigma: Deletion of Volume Shadow Copies via WMI with PowerShell - PS Script (60%) |
| 116340 to 116359 | Data is overwritten or deleted for good with system tools | own work | none above 60% |
| 116360 to 116379 | A system program that never uses the network or a helper gets foreign code | own work | Sigma: Remote Thread Creation In Uncommon Target Image (83%); Sigma: Uncommon GrantedAccess Flags On LSASS (80%); Sigma: Potential Defense Evasion Via Raw Disk Access By Uncommon Tools (80%) |
| 116380 to 116399 | Named pipe with the name of a known attack framework | own work | none above 60% |
| 116600 to 116619 | The domain is explored with command line tools | own work | Sigma: Renamed AdFind Execution (70%); Sigma: msDS-ManagedAccountPrecededByLink Attribute Modified (60%) |
| 116620 to 116639 | Account, group, share or system data is asked for by a command line tool | own work | none above 60% |
| 116640 to 116659 | Network tool stores WLAN passwords, forwards ports or records traffic | own work | Sigma: Potential System DLL Sideloading From Non System Locations (60%) |
| 116660 to 116679 | A known scan or directory tool is started | own work | Sigma: HackTool - Bloodhound/Sharphound Execution (66%) |
| 116680 to 116699 | Remote support tool is started or installed that attackers use a lot | own work | Sigma: New Connection Initiated To Potential Dead Drop Resolver Domain (71%) |
| 116800 to 116819 | Program is started by remote management from another computer | own work | Sigma: Remote Code Execute via Winrm.vbs (71%) |
| 116820 to 116839 | Remote desktop is misused: taken over, opened or used without a window | own work | Sigma: Potential MSTSC Shadowing Activity (60%) |
| 116840 to 116859 | Hidden admin share of another computer is connected or gets a file | own work | Sigma: Suspicious Copy From or To System Directory (66%) |
| 116860 to 116879 | Archive with a password or of whole folders is packed from the command line | own work | none above 60% |
| 116880 to 116899 | Data is sent out with a copy tool for cloud storage or a web request | own work | Sigma: PUA - Rclone Execution (60%) |
| 116900 to 116919 | Script or system tool asks for a name of a chat, paste or tunnel service | own work | Sigma: New Connection Initiated To Potential Dead Drop Resolver Domain (80%) |
| 116920 to 116939 | System helper that has no business on the network connects to the internet | own work | none above 60% |
| 116940 to 116959 | Very long or odd DNS question, sign of data in DNS | own work | none above 60% |
| 116960 to 116979 | Mining of digital coins | own work | Sigma: Network Communication With Crypto Mining Pool (70%) |
| 117000 to 117019 | Someone is added to a powerful group of the domain | own work | none above 60% |
| 117020 to 117039 | Sensitive attribute of the directory is changed | own work | Sigma: Potential Active Directory Reconnaissance/Enumeration Via LDAP (60%) |
| 117040 to 117059 | Computer account with a strange name, or renamed, in a login or ticket event | own work | none above 60% |
| 117060 to 117079 | Login with a new set of credentials or with NTLM and an empty key | own work | none above 60% |
| 117080 to 117099 | The print service loads a new driver file or starts a shell | own work | none above 60% |
| 117120 to 117139 | Root certificate is installed or a private key is exported by command | own work | none above 60% |
| 117140 to 117159 | Rights of the system are taken through a pipe | own work | none above 60% |
| 114700 to 114719 | Stored logins of a browser, a file transfer or a cloud tool are read by a foreign program | own work | none above 60% |
| 114720 to 114739 | Old file with passwords of group policies is read over the network | own work | none above 60% |
| 114740 to 114759 | The login notifier of Windows writes a file | own work | none above 60% |
| 115060 to 115079 | PowerShell runs code that is hidden in an environment variable or in reversed text | own work | none above 60% |
| 115080 to 115099 | Screen, camera or microphone is recorded by a command line tool | own work | none above 60% |
| 115560 to 115579 | A console file (msc) from a user folder or a camouflaged Windows folder is opened | own work | none above 60% |
| 115580 to 115599 | The service manager starts a shell or a program straight in the Windows folder | own work | none above 60% |
| 115600 to 115619 | Program runs out of a folder where no program belongs | own work | Sigma: HackTool - LaZagne Execution (62%) |
| 115620 to 115639 | Net tool hands a shell to the network | own work | none above 60% |
| 115640 to 115659 | Installer starts a script tool or a library in a user folder in a hidden window | own work | none above 60% |
| 115660 to 115679 | Console host starts a program without a window | own work | none above 60% |
| 116060 to 116079 | Outlook or Office is made to load macros or a foreign project | own work | none above 60% |
| 116080 to 116099 | Start folder is moved, or a rarely known library entry of a service is set | own work | Sigma: User Shell Folders Registry Modification via CommandLine (60%) |
| 116120 to 116139 | Link between a file ending and a program is changed from the command line | own work | none above 60% |
| 116400 to 116419 | Defender blocks an action by its attack surface rules | own work | none above 60% |
| 116420 to 116439 | Protection of the logon service or the event tracing of .NET is switched off | own work | none above 60% |
| 116440 to 116459 | A service is hidden or locked by its access rights | own work | none above 60% |
| 116460 to 116479 | Tool that blinds protection software is named on the command line | own work | none above 60% |
| 116700 to 116719 | Output of a look around command is collected in a file | own work | none above 60% |
| 117160 to 117179 | Program is copied to a hidden admin share | own work | none above 60% |
| 117180 to 117199 | Foreign program starts a thread inside of a browser | own work | Sigma: New Connection Initiated To Potential Dead Drop Resolver Domain (67%) |
| 117200 to 117219 | Computer is asked over the network in a way that makes it log in elsewhere | own work | none above 60% |
| 117220 to 117239 | Many documents are copied by file ending into a gathering folder | own work | none above 60% |
| 117240 to 117259 | Browser is ended by a command line tool | own work | none above 60% |
| 117260 to 117279 | Data is copied to a cloud storage by a command | own work | none above 60% |
| 117280 to 117299 | Traces of remote desktop are removed | own work | SOCFortress: rule 203172 (87%) |
| 117400 to 117419 | Shell of a Linux computer is connected to the network (reverse shell) | own work | Sigma: Potential Netcat Reverse Shell Execution (60%) |
| 117420 to 117439 | Tool that can run other programs is started with root rights in a way that opens a shell | own work | none above 60% |
| 117440 to 117459 | Rules for sudo or doas are changed, or used without a password | own work | none above 60% |
| 117460 to 117479 | A kernel module is loaded or removed by hand | own work | none above 60% |
| 117480 to 117499 | A timed job is created or changed on Linux | own work | none above 60% |
| 117500 to 117519 | Start script, service file or shell profile is written on Linux | own work | none above 60% |
| 117520 to 117539 | Preloaded library is set on Linux | own work | none above 60% |
| 117540 to 117559 | Login key for root is added, or the settings of the SSH server are edited by hand | own work | Sigma: Systemd Service Creation (60%) |
| 117840 to 117859 | Login key of a user is added on Linux | own work | none above 60% |
| 117560 to 117579 | Password or key files of Linux are read or copied by a tool | own work | none above 60% |
| 117580 to 117599 | Protection, logging or firewall of a Linux computer is stopped | own work | none above 60% |
| 117600 to 117619 | Logs, history or time stamps are removed on Linux | own work | none above 60% |
| 117620 to 117639 | Disk, boot folder or whole folders are destroyed on Linux | own work | none above 60% |
| 117640 to 117659 | File gets root rights, is made open for all or locked on Linux | own work | none above 60% |
| 117660 to 117679 | Text from the network or hidden text is given straight to a shell on Linux | own work | Sigma: Suspicious Activity in Shell Commands (60%) |
| 117680 to 117699 | Program is run from a memory or temporary folder on Linux | own work | none above 60% |
| 117700 to 117719 | Web server, database or Java service starts a shell on Linux | own work | none above 60% |
| 117720 to 117739 | Second root account is made, or the password file is written by hand | own work | none above 60% |
| 117820 to 117839 | Account is created or changed on Linux | own work | none above 60% |
| 117740 to 117759 | Account, network or system data is asked for by several known tools on Linux | own work | none above 60% |
| 117760 to 117779 | Container is started in a way that opens the host | own work | none above 60% |
| 117780 to 117799 | macOS script asks for a password, reads the key chain or starts a shell | own work | none above 60% |
| 117800 to 117819 | Login module of Linux (PAM) is changed | own work | none above 60% |
| 118400 to 118419 | AWS: logging, detection or a protection is switched off or deleted | own work | none above 60% |
| 118420 to 118439 | AWS: setting of a trail, the life time of stored logs or a detector is changed | own work | none above 60% |
| 118440 to 118459 | AWS: someone gets new keys, a console password or a wider policy | own work | none above 60% |
| 118460 to 118479 | AWS: storage, disk copy or machine image is opened for everyone or a foreign account | own work | none above 60% |
| 118480 to 118499 | AWS: copy of stored data to another place is set up | own work | none above 60% |
| 118500 to 118519 | AWS: second login factor is removed or replaced | own work | none above 60% |
| 118520 to 118539 | AWS: many passwords or secrets are fetched in short time | own work | none above 60% |
| 118540 to 118559 | AWS: login of the root account, or console login without a second factor | own work | none above 60% |
| 118560 to 118579 | AWS: SSH key is sent to a running machine | own work | none above 60% |
| 118580 to 118599 | AWS: network filter is opened for the whole internet | own work | none above 60% |
| 118600 to 118619 | AWS: backups, keys or knowledge stores are deleted or versions switched off | own work | none above 60% |
| 118620 to 118639 | AWS: code of a function or a container image is replaced | own work | none above 60% |
| 118640 to 118659 | AWS: many refused calls in short time | own work | none above 60% |
| 118800 to 118819 | Entra ID: a powerful role or right is given to an account or an app | own work | none above 60% |
| 118820 to 118839 | Entra ID: an app gets a new secret, certificate, owner or consent for all | own work | Sigma: Added Credentials to Existing Application (69%) |
| 118840 to 118859 | Entra ID: second login factor or device of an account is changed | own work | SOCFortress: rule 202507 (100%) |
| 118860 to 118879 | Entra ID: company wide protection of logins is weakened | own work | none above 60% |
| 118880 to 118899 | Entra ID: account is switched on again, reset by an admin or changed in its nature | own work | Sigma: Suspicious Manipulation Of Default Accounts Via Net.EXE (80%); Sigma: User State Changed From Guest To Member (60%) |
| 118900 to 118919 | Entra ID: many refused logins or second factor questions in short time | own work | none above 60% |
| 118920 to 118939 | Entra ID: login with a device code, by a script tool, or refused consent to an app | own work | none above 60% |
| 118940 to 118959 | Azure: automation script or its web address is created | own work | none above 60% |
| 118960 to 118979 | Intune: many computers are wiped or retired | own work | none above 60% |
| 119000 to 119019 | Microsoft 365: rule that forwards or hides mail is created | own work | none above 60% |
| 119020 to 119039 | Microsoft 365: rights to read a foreign mailbox are given | own work | Sigma: Mailbox Export to Exchange Webserver (60%) |
| 119040 to 119059 | Microsoft 365: search through all mailboxes is started or its result is taken out | own work | none above 60% |
| 119060 to 119079 | Microsoft 365: recording of events or mail protection is switched off | own work | none above 60% |
| 119080 to 119099 | Microsoft 365: Microsoft itself reports an alert | own work | none above 60% |
| 119100 to 119119 | Microsoft 365: one user loads or deletes very many files or mails in short time | own work | none above 60% |
| 119120 to 119139 | GitHub: protection of the company or its recording is switched off | own work | none above 60% |
| 119200 to 119219 | VMware ESXi: protection of the server is lowered | own work | none above 60% |
| 119220 to 119239 | VMware ESXi: command line access is switched on | own work | none above 60% |
| 119240 to 119259 | VMware ESXi: account is added, removed or made administrator | own work | Sigma: Powershell LocalAccount Manipulation (66%) |
| 119260 to 119279 | VMware ESXi: shell command as used in attacks | own work | none above 60% |
| 119280 to 119299 | VMware ESXi: root logs in directly | own work | none above 60% |
| 119300 to 119319 | VMware ESXi: disk of a machine is downloaded | own work | none above 60% |
| 119320 to 119339 | VMware ESXi: clock is set to a far away date | own work | none above 60% |
| 119400 to 119419 | Cisco firewall or router: logging is switched off or an account is made | own work | none above 60% |
| 119420 to 119439 | Login to a Linux server with a name that looks like a password | own work | none above 60% |
| 115100 to 115119 | Program from the desktop, a public or a temporary folder talks to the network | own work | Sigma: File Download Via Bitsadmin To A Suspicious Target Folder (66%) |
| 115120 to 115139 | Program from the desktop, a public or a temporary folder loads the libraries of .NET, tasks, passwords or the directory | own work | none above 60% |
| 115140 to 115159 | Program from the desktop, a public or a temporary folder starts a tool of Windows | own work | none above 60% |
| 115160 to 115179 | Program is started from the desktop, a public or a temporary folder | own work | Sigma: File Download Via Bitsadmin To A Suspicious Target Folder (66%) |
| 115780 to 115799 | Unsigned library is loaded from a folder of a user | own work | Sigma: Odbcconf.EXE Suspicious DLL Location (87%); Sigma: Suspicious Process Access to LSASS with Dbgcore/Dbghelp DLLs (87%) |
| 116100 to 116119 | Foreign program carries PowerShell inside of itself | own work | none above 60% |
| 116180 to 116199 | Command line or script tool writes to a protected place of the registry | own work | none above 60% |
| 117320 to 117339 | File that Windows or Python runs by itself is written | own work | none above 60% |
| 119480 to 119499 | Looks like a known harmless case of: PowerShell starts with a hidden or encoded command | own work | none above 60% |
| 119500 to 119519 | Looks like a known harmless case of: Script unpacks hidden code out of base64 or compressed text | own work | none above 60% |
| 119520 to 119539 | Looks like a known harmless case of: PowerShell with switches that hide it and skip its safety settings | own work | none above 60% |
| 119540 to 119559 | Looks like a known harmless case of: rundll32 is used to run script, a web address or a strange file | own work | none above 60% |
| 119560 to 119579 | Looks like a known harmless case of: Rarely used Windows helper starts another program | own work | none above 60% |
| 119580 to 119599 | Looks like a known harmless case of: A web, database or mail server program starts a shell | own work | Sigma: Suspicious Web Server Child Process Reconnaissance Activity (60%) |
| 119600 to 119619 | Looks like a known harmless case of: A scheduled task that runs a script tool or a file from a user folder is created | own work | none above 60% |
| 119620 to 119639 | Looks like a known harmless case of: A scheduled task is made from the command line with high rights or by an XML file | own work | Sigma: Suspicious Schtasks Schedule Types (81%) |
| 119640 to 119659 | Looks like a known harmless case of: A server or browser is given a foreign module or extension | own work | none above 60% |
| 119660 to 119679 | Looks like a known harmless case of: Windows firewall is switched off or opened from the command line | own work | Sigma: Firewall Disabled via Netsh.EXE (66%) |
| 119680 to 119699 | Looks like a known harmless case of: Files are hidden or their rights are opened from the command line | own work | Sigma: File or Folder Permissions Modifications (75%) |
| 119700 to 119719 | Looks like a known harmless case of: Program is started by remote management from another computer | own work | none above 60% |
| 119720 to 119739 | Looks like a known harmless case of: The print service loads a new driver file or starts a shell | own work | none above 60% |
| 119740 to 119759 | Looks like a known harmless case of: A kernel module is loaded or removed by hand | own work | none above 60% |
| 119760 to 119779 | Looks like a known harmless case of: Web server, database or Java service starts a shell on Linux | own work | Sigma: Suspicious Web Server Child Process - Linux (62%) |
| 119780 to 119799 | Looks like a known harmless case of: Known words of the password tool Mimikatz or a relative of it | own work | none above 60% |
| 119800 to 119819 | Looks like a known harmless case of: A scheduled task that runs a script tool or a file from a user folder is created | own work | none above 60% |
| 119820 to 119839 | Looks like a known harmless case of: Autostart entry points to a script tool or a file in a user folder | own work | none above 60% |
| 119840 to 119859 | Looks like a known harmless case of: Security settings of Windows are changed in the registry | own work | none above 60% |
| 119860 to 119879 | Looks like a known harmless case of: The print service loads a new driver file or starts a shell | own work | none above 60% |
| 119880 to 119899 | Looks like a known harmless case of: Start script, service file or shell profile is written on Linux | own work | none above 60% |
| 119440 to 119459 | Looks like a known harmless case of: Network tool stores WLAN passwords, forwards ports or records traffic | own work | Sigma: Potential System DLL Sideloading From Non System Locations (60%) |
| 119460 to 119479 | Program in the folder of a known browser or chat program in the user profile did something that is an alarm for others | own work | Sigma: New Connection Initiated To Potential Dead Drop Resolver Domain (78%) |
| 119900 | Program or script is written to the temporary folder by Office, a script host or a Windows tool: ... | own work, child of rule 92213 of Wazuh | |
| 119901 | Program or script is written to the temporary folder: ... | own work, child of rule 92213 of Wazuh | |
| 119902 | File in the temporary folder with a harmless ending, for example .json or .exe.log | own work, child of rule 92213,92204,92201 of Wazuh | |
| 119914 | File in the temporary folder with the ending of a program in the middle of its name: ... | own work, child of rule 92213,92204,92201 of Wazuh | |
| 119903 | PowerShell tests the script policy with a small file of its own | own work, child of rule 92213,92201 of Wazuh | |
| 119904 | Explorer is opened without the right to change its memory | own work, child of rule 92910 of Wazuh | |
| 119905 | Explorer is opened by a part of Windows | own work, child of rule 92910 of Wazuh | |
| 119906 | Explorer is opened by Sysmon | own work, child of rule 92910 of Wazuh | |
| 119915 | Process Explorer in a protected folder opens Explorer | own work, child of rule 92910 of Wazuh | |
| 119917 | Once an hour for each computer: a program with the name of Process Explorer in an unprotected folder opens Explorer with all rights: ... | own work, child of rule 92910 of Wazuh | |
| 119916 | Again within an hour: a program with the name of Process Explorer in an unprotected folder opens Explorer: ... | own work, child of rule 119917 of Wazuh | |
| 119907 | Windows Update sets the audit entries of its files | own work, child of rule 60112 of Wazuh | |
| 119908 | PowerShell library is loaded by the .NET compiler or a console of Windows | own work, child of rule 92151 of Wazuh | |
| 119909 | Library of the password store is loaded by a part of Windows | own work, child of rule 92153 of Wazuh | |
| 119910 | Short cut is put on the common desktop | own work, child of rule 92207 of Wazuh | |
| 119911 | OneDrive registers its parts in the user's folder | own work, child of rule 92309 of Wazuh | |
| 119912 | Session part of Windows starts a thread in the logon service | own work, child of rule 92403 of Wazuh | |
| 119913 | Windows itself adds, changes or deletes a firewall rule | own work, child of rule 67006,67007,67008 of Wazuh | |
| 114400 to 114404, 114410, 114411 | groups without alarm and the decoder for Sysmon for Linux | own work | |
