# How the rules were tested

The recordings were played through the original rule engine of Wazuh 4.14.12, with and without these rules.

**Check on hidden recordings.** 338 public attack recordings in 86 technique groups were kept away from the writing of the rules and scored by a separate examiner. A recording counts as caught when an alarm of that level comes from a rule that stays silent on normal Windows days.

| | Level 7 or higher | Level 12 or higher |
|---|---|---|
| Standard rules of Wazuh 4.14.12 | 50 of 338, 14.8% (9.9 to 19.5) | 31 of 338, 9.2% (5.8 to 13.4) |
| With version 1 of these rules | 131 of 338, 38.8% (32.6 to 45.8) | 73 of 338, 21.6% (14.9 to 29.3) |
| **With version 2 of these rules** | **130 of 338, 38.5% (32.4 to 45.6)** | **72 of 338, 21.3% (14.6 to 29.2)** |
| With the SOCFortress rules, for comparison | 80 of 338, 23.7% (17.9 to 29.5) | 54 of 338, 16.0% (11.7 to 21.2) |

In brackets: 95% interval. Without alarms on the set up of the test computers, version 2 catches 113 and the standard rules catch 32 of 338 at level 7 or higher. In 83 of 338 a rule of version 2 also names the right technique or tactic.

Version 2 catches as much as version 1 within chance. It was made to be harder to evade, not to catch more. That it is harder to evade was read in the rules, not measured.

Alarms for each hidden normal machine and day, three Windows machines, 8 days:

| | Level 7 or higher | Level 12 or higher |
|---|---|---|
| Standard rules | 3,626 | 2,891 |
| With version 1 | 932 | 655 |
| **With version 2** | **919** | **655** |

Version 2 gives 448 alarms of level 7 or higher a day on the middle machine and 1,575 on the loudest. At level 12 or higher the middle machine gives 8 a day, nearly all the rest comes from one machine. None of the three used Process Explorer in a way that shows how loud it is, see "Trust in names".

More than half of the hidden recordings had been on the list of an early draft of the split. Their contents were not looked at, and version 1 was not better on them (38.5% against 39.2%).
These are recordings from laboratories. The share of real attacks that is found is not known.

**Our own check.** See [results.json](results.json). It uses the recordings the rules were built on, so its numbers are higher. In short:

* The rules were built on one part of the recordings. Whole technique groups were kept aside while building, their number is given apart.
* Quiet days: four Windows machines. A Windows rule that fired on one of them at level 7 or higher was repaired or taken out.
* Quiet Linux data is thin: ten servers of a public data set with few process records, and one Ubuntu system on which we did usual admin work. New services, timed jobs and changes of sudo or SSH settings raise an alarm on purpose, also when an admin makes them.
* Cloud, ESXi, Cisco and macOS had no quiet data at all.
* A recording counts as caught when any alarm in it is one that quiet machines do not give. The alarm need not name the right technique. The share where it does is given too, and it is lower.
* Nobody can measure attacks that were never recorded. These rules do not replace a look at your own logs.

## Trust in names

A program can give itself any name. The rules that lower an alarm trust a program only by its full path in a folder where ordinary users cannot write. One rule trusts the folder of OneDrive in the user profile, it lowers the alarm to level 7 and no further.
Process Explorer is not made calm any more since version 2. It opens every program with all rights and gives one alarm of level 12 each time it looks at Explorer. That is on purpose. If you use it every day, write an own child of rule 92910 with the full path of your copy, in a folder that only admins can change.
Some of the Windows and Linux rules leave out a known harmless command by its words, for example the first commands of Ansible or the start script of Amazon machines. An attacker can copy such words. So these cases do not vanish: they are noted at level 5 by a second rule, and the list of rules says next to each rule what its exception could hide. Look at level 5 too when you search for an attack.
Some rules leave out browsers, script languages and other known programs by their file name or folder, also folders in the user profile. There a false name or place can keep our alarm away. Two calm rules go by the name of a file: temporary files, and the files PowerShell writes to test its own policy. The next version will close the gaps we know.

## Changes in version 2

* The calm rules trust programs by their full path only. Process Explorer is loud again, a file name alone is not enough for Sysmon, and OneDrive goes down to level 7 only.
* Exceptions by words are noted at level 5, before they vanished.
* Many word lists were written anew and made more general, see [ORIGINS.md](../ORIGINS.md).
* The installer finds rule numbers in any form of writing.
* Licence GPL 2.0.
