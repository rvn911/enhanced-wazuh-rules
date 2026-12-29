<p align="center"><img src="docs/banner.svg" alt="Enhanced Wazuh Standard Rules, a community rule set for Wazuh 4" width="860"></p>

<p align="center">
  <img src="https://img.shields.io/badge/built%20for-Wazuh%204.14-2f7fb8" alt="Built for Wazuh 4.14">
  <img src="https://img.shields.io/badge/mapped%20to-MITRE%20ATT%26CK-8a4fb5" alt="Mapped to MITRE ATT&CK">
  <img src="https://img.shields.io/badge/release-2-3a9d6e" alt="Release 2">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-GPL%202.0-3a9d6e" alt="Licence: GPL 2.0"></a>
</p>

More detection rules for [Wazuh](https://wazuh.com) 4.14, and a small set that calms some very loud standard rules. The standard rules stay as they are: nothing is deleted or overwritten.

## 📊 Before and after

338 public attack recordings were kept away from the writing of the rules and scored separately. A recording counts as caught when an alarm comes from a rule that stays silent on normal Windows days.

| | Caught, level 7 or higher | Caught, level 12 or higher | Alarms per quiet machine and day, level 7 or higher |
|---|---|---|---|
| Standard rules of Wazuh 4.14.12 | 50 of 338 (14.8%) | 31 (9.2%) | 3,626 |
| **With these rules, release 2** | **130 of 338 (38.5%)** | **72 (21.3%)** | **919** |

The 95% interval for the 38.5% is 32.4 to 45.6. The quiet machines were three Windows computers. The middle one gave 448 alarms a day, the loudest 1,575.

**Read this with care.** About 6 in 10 recordings are still missed. The recordings come from laboratories, so this is not the share of real attacks that Wazuh finds. All numbers and how they were made: [docs/TESTS.md](docs/TESTS.md).

## 🚀 Install, on a test server first

```bash
git clone https://github.com/rvn911/enhanced-wazuh-rules.git
cd enhanced-wazuh-rules
sudo ./install.sh
```

The script makes a backup, copies the files and runs the Wazuh configuration test. If the test fails, everything goes back by itself. It asks before the restart and never touches `local_rules.xml`.

| You want to | Command |
|---|---|
| Leave out the calm set | `sudo ./install.sh --no-quiet` |
| Check the rules with invented events, in a throw away copy | `sudo python3 tests/run_tests.py` |
| Take everything out again | `sudo ./uninstall.sh` |

Watch the number of alarms for a week before you go on to the live server.

## 🖥️ What the computers must send

A standard Windows agent reads only the security, system and application logs. Most Windows rules need more:

* Sysmon, with the channel `Microsoft-Windows-Sysmon/Operational`
* `Microsoft-Windows-PowerShell/Operational` with script block logging
* `Microsoft-Windows-Windows Defender/Operational`
* Event 4688 with the command line, if there is no Sysmon

On Linux: auditd with a rule for `execve`, or Sysmon for Linux.

## 📁 What is inside

| Path | What it is |
|---|---|
| [`rules/`](rules) | Windows rules, Linux rules, the calm set, and a decoder for Sysmon for Linux |
| [`rules-untested/`](rules-untested) | Cloud, ESXi, Cisco and macOS. Never tested on normal days, only installed with `--untested` |
| [`docs/RULES.md`](docs/RULES.md) | Every rule with its level, ATT&CK technique and known false alarms |
| [`docs/TESTS.md`](docs/TESTS.md) | How the rules were tested, and all results |
| [`ORIGINS.md`](ORIGINS.md) | Where each rule comes from |

The rules use the numbers 114400 to 119913, and 100000 to 119999 is kept for this project. If you already use one of the numbers, the installer stops and changes nothing.

## ⚠️ Known limits

* **Process Explorer is very loud.** Each time it looks at Explorer, a standard rule gives an alarm of level 12, and these rules do not calm it. One test machine gave thousands of alarms in two days.
* **Names can fool some rules.** Some rules leave out known programs by file name or folder. An attacker who uses such a name or folder can keep that rule silent. The next release will close the gaps we know.
* **Exceptions by words leave a note at level 5.** Look at level 5 too when you search for an attack.
* **Quiet Linux data is thin.** Expect some tuning on Linux servers.
* **Wazuh 4 only.** Wazuh 5 does not load rules of this kind.
* The rules were written with the help of AI and checked by tests. Read them before you rely on them.

## 📄 Licence

[GPL 2.0](LICENSE), like the standard rules of Wazuh that these build on.

This is a community project. It is not made, checked or supported by Wazuh, Inc. Wazuh is a trademark of its owner.
