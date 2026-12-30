# How the rules were tested

**All hidden numbers on this page belong to version 3 or older.** Version 3.1 is a safety update and was not scored on hidden recordings, see "Changes in version 3.1".

The recordings were played through the original rule engine of Wazuh 4.14.12, with and without these rules.

**Check on hidden recordings.** 338 public attack recordings in 86 technique groups were kept away from the writing of the rules and scored by a separate examiner. A recording counts as caught when an alarm of that level comes from a rule that stays silent on normal Windows days.

| | Level 7 or higher | Level 12 or higher |
|---|---|---|
| Standard rules of Wazuh 4.14.12 | 50 of 338, 14.8% (9.9 to 19.5) | 31 of 338, 9.2% (5.8 to 13.4) |
| With version 1 of these rules | 131 of 338, 38.8% (32.6 to 45.8) | 73 of 338, 21.6% (14.9 to 29.3) |
| With version 2 of these rules | 130 of 338, 38.5% (32.4 to 45.6) | 72 of 338, 21.3% (14.6 to 29.2) |
| **With version 3 of these rules** | **139 of 338, 41.1% (34.1 to 49.3)** | **72 of 338, 21.3% (14.6 to 29.2)** |
| With the SOCFortress rules, for comparison | 80 of 338, 23.7% (17.9 to 29.5) | 54 of 338, 16.0% (11.7 to 21.2) |

In brackets: 95% interval. Without alarms on the set up of the test computers, version 3 catches 122 and the standard rules catch 32 of 338 at level 7 or higher. In 87 of 338 a rule of version 3 also names the right technique or tactic.

Version 3 catches 9 recordings more than version 2 at level 7 or higher and loses none. That is 2.7 points, 95% interval 0.5 to 5.6. The gain lies in 5 of the 86 technique groups, and only 4 of the 9 are caught by a rule that names the right technique or tactic. At level 12 nothing changed. Against version 1 the gain is not safely larger than chance.

All three versions were scored on the same hidden recordings, and between the exams the author of the rules was told the totals and the weak points found by reading the rules. So the hidden set is used up. A later version needs new recordings.

Version 2 catches as much as version 1 within chance. It was made to be harder to evade, not to catch more. That it is harder to evade was read in the rules, not measured.

Alarms for each hidden normal machine and day, three Windows machines, 8 days:

| | Level 7 or higher | Level 12 or higher |
|---|---|---|
| Standard rules | 3,626 | 2,891 |
| With version 1 | 932 | 655 |
| With version 2 | 919 | 655 |
| **With version 3** | **920** | **655** |

Version 3 gives 448 alarms of level 7 or higher a day on the middle machine and 1,577 on the loudest. At level 12 or higher the middle machine gives 8 a day, nearly all the rest comes from one machine. None of the three used Process Explorer in a way that shows how loud it is, see "Trust in names".

More than half of the hidden recordings had been on the list of an early draft of the split. Their contents were not looked at, and version 1 was not better on them (38.5% against 39.2%).
These are recordings from laboratories. The share of real attacks that is found is not known.

**Version 3 against version 2, our own check.** 1,043 recordings of the building part can be read. 271 of them belong to technique groups that were set aside while the new rules were written.

| Caught | Version 2 | Version 3 |
|---|---|---|
| Set aside groups, level 7 or higher | 118 of 271, 43.5% | 131 of 271, 48.3% |
| Set aside groups, level 12 or higher | 64 of 271, 23.6% | 64 of 271, 23.6% |
| Recordings the new rules were written from, level 7 or higher | 458 of 772, 59.3% | 506 of 772, 65.5% |
| The same, level 12 or higher | 210 of 772, 27.2% | 210 of 772, 27.2% |

The gain in the set aside groups is 4.8 points, 95% interval 0.9 to 11.6. It comes from 6 of 27 groups. No recording that version 2 or the standard rules caught is lost.
42 new rule blocks for attacks were written. We looked once at the set aside groups and threw out every new block that caught nothing new there. 7 stayed, 35 went. The size of the gain in the set aside groups does not depend on this choice.

| Alarms of level 7 or higher a day on our quiet machines | Standard rules | Version 2 | Version 3 |
|---|---|---|---|
| Windows 11, first set up and installs | 6,033 | 527 | 527 |
| Windows Server 2022 in Azure, with Process Explorer | 13,651 | 3,911 | 164 |
| Windows Server 2022, domain controller being set up | 2,056 | 212 | 212 |
| Windows 7 | 4,147 | 365 | 365 |

None of the new rules gave an alarm on these days, apart from the two hourly rules about Process Explorer, two alarms each. The new rules were chosen with these days in view, so other computers will show more.

**Our own check in full.** See [results.json](results.json). It uses the recordings the rules were built on, so its numbers are higher. In short:

* The rules were built on one part of the recordings. Whole technique groups were kept aside while building, their number is given apart.
* Quiet days: four Windows machines. A Windows rule that fired on one of them at level 7 or higher was repaired or taken out.
* Quiet Linux data is thin: ten servers of a public data set with few process records, and one Ubuntu system on which we did usual admin work. New services, timed jobs and changes of sudo or SSH settings raise an alarm on purpose, also when an admin makes them.
* Cloud, ESXi, Cisco and macOS had no quiet data at all.
* A recording counts as caught when any alarm in it is one that quiet machines do not give. The alarm need not name the right technique. The share where it does is given too, and it is lower.
* Nobody can measure attacks that were never recorded. These rules do not replace a look at your own logs.

## Trust in names

A program can give itself any name. So the rules leave out a program by its full path, in a folder where ordinary users should not be able to write. The temporary folders inside of `C:\Windows` do not count as such a folder, and a Windows folder on another drive does not either.

Since version 3.1 the publicly known folders below `C:\Windows` where ordinary users can write by default do not count either. Examples are `Tasks`, `tracing`, `System32\spool\drivers\color`, `System32\spool\PRINTERS`, `System32\Microsoft\Crypto\RSA\MachineKeys`, `System32\FxsTmp`, and the same below `SysWOW64`. They stand in one shared exclusion, and every rule that trusts a Windows folder as a whole uses it. A path with a short name such as `MICROS~1` is not trusted there, because it could hide such a folder.

**Known gaps that stay:**

* The list of these folders comes from public knowledge. We did not read the rights on a live Windows for it. Software that opens up another folder below `C:\Windows` or `C:\Program Files` makes a new gap.
* A program with the file name and the folder of a browser or chat program in the user profile leaves only the note at level 5 in rules 114700, 115960, 116682, 116900, 116902, 116903 and 117180.
* PsExec and ProcDump may lie in any folder as long as they carry their own name. Rule 115180 notes each such start at level 5.
* Rules 114500 and 114501 trust Python, Perl, Ruby and Rust also in their usual folders outside of the protected ones, and rule 116284 trusts installers in the download and temporary folder of a user. Both leave a note at level 5.
* On Linux the rules for audit records still leave out package tools by name, because these records are matched as text.

Some exceptions cannot be tied to such a folder. Browsers and chat programs in the user profile, installers, the names of printer drivers, script languages with the same form of command, and known harmless commands by their words. In nearly all these cases a second rule notes the event at level 5. The list of rules says next to each rule what its exception could hide.
One rule trusts the folder of OneDrive in the user profile, it lowers the alarm to level 7 and no further.

**Process Explorer** opens every program with all rights, several times a minute. The event does not hold the checksum or the maker of the program, so Wazuh cannot tell the real one from a false one. In `C:\Program Files` it is calm, and only with exactly the access value it always uses. In any other folder there is one alarm of level 12 an hour, for each computer and each path of the program, and rule 119916 notes the further cases at level 5. The same goes for tools that open LSASS, rules 114760 and 114780.

Until version 3 this hour counted for all computers together, because the option `ignore` of Wazuh keeps one time for each rule. Version 3.1 does it the other way round. The loud rule always answers first, and a quiet rule with `if_matched_sid`, `frequency` and `same_field` takes over when the loud one spoke within the last hour. The source code of Wazuh 4.14.12 compares the agent for such rules, so each computer has its own hour. Tests with two computers and two paths confirm it.

This has a price. Wazuh remembers only its last 8,192 matched events, for all computers together. We tried it: after 7,000 other events the quiet rule still answered, after 9,000 the loud one came back. So on a busy server the loud alarm comes more often than once an hour. It gets louder then, never quieter. The setting `memory_size` in the `global` part of `ossec.conf` raises the number, we did not test other values.

**The test files of PowerShell** are noted at level 5, before they vanished. If a program from a user folder writes such a file, or if such a file is started, there is an alarm of level 10.

## Changes in version 3.1

A safety update. It closes gaps that were found by reading the rules. There are no new detections and nothing was tuned to recordings. The only new rule block, 115180, is a note at level 5.

* Folders below `C:\Windows` where ordinary users can write are no longer trusted, in all rules that trust a Windows folder as a whole.
* Browser and chat programs in the user profile are left out only with their known file name in their known folder.
* Rules that went by a name alone now ask for the protected or usual folder, or leave a note at level 5. This goes for 114500, 114501, 116284 and 115542 on Windows, and for 117540, 117800 and 117840 on Linux. Rule 114680 was covered already by rules 114760 and 114780.
* PsExec must carry its own name. Before, it could take the name of ProcDump.
* The quiet hour of 119917 and 114760 counts for each computer and each path of the program.

**Version 3.1 was not scored on hidden recordings.** The hidden set is used up, and the hidden numbers above belong to version 3.

Our own check, on the recordings the rules were built on: version 3.1 catches 637 of 1,043 at level 7 or higher and 274 at level 12 or higher. These are the same recordings as with version 3, none lost and none gained. No recording changed its result, so they show only that nothing broke. That the gaps are closed is shown by tests with invented events: 58 new tests, one or more for each kind of event. All 172 tests pass.

The four quiet Windows machines gave 1,961 alarms of level 7 or higher in all six days, version 3 gave 1,959. At level 12 or higher it is 97 instead of 95. The two more are the hourly rules about Process Explorer. The two quiet Linux sets gave the same number as before.

## Changes in version 3

* Most exceptions by program name in any folder are gone or leave a note at level 5.
* Mimikatz commands are found in a program with the name of Python, Perl, Ruby or Rust too.
* Process Explorer is calm in a protected folder and gives one loud alarm an hour elsewhere.
* Files in the temporary folder are calmed only with a short list of harmless endings.
* New rules for programs that run from the desktop, a public or a temporary folder, for unsigned libraries in user folders, for PowerShell inside of a foreign program, and for script tools that write to protected places of the registry or the system folder.

## Changes in version 2

* The calm rules trust programs by their full path only. Process Explorer is loud again, a file name alone is not enough for Sysmon, and OneDrive goes down to level 7 only.
* Exceptions by words are noted at level 5, before they vanished.
* Many word lists were written anew and made more general, see [ORIGINS.md](../ORIGINS.md).
* The installer finds rule numbers in any form of writing.
* Licence GPL 2.0.
