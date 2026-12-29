<p align="center"><img src="docs/banner.svg" alt="Enhanced Wazuh Standard Rules, a community rule set for Wazuh 4" width="860"></p>

<p align="center">
  <img src="https://img.shields.io/badge/built%20for-Wazuh%204.14-2f7fb8" alt="Built for Wazuh 4.14">
  <img src="https://img.shields.io/badge/mapped%20to-MITRE%20ATT%26CK-8a4fb5" alt="Mapped to MITRE ATT&CK">
  <img src="https://img.shields.io/badge/status-first%20release%20in%20testing-e0a030" alt="Status: first release in testing">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-GPL%202.0-3a9d6e" alt="Licence: GPL 2.0"></a>
</p>

An extra set of detection rules for [Wazuh](https://wazuh.com). It adds rules for attacks the standard set lets through, and tunes a few standard rules that are very loud.

> **The rules are not here yet.** They are being tested right now. They will be added once the results are in, together with the numbers, good or bad.

## 🛡️ What you will get

* New rules for Windows and Linux, each with its MITRE ATT&CK technique
* A tuned version of the loudest standard rules, in a file of its own, so you can leave it out
* A list of all rules, with what they find and when they can be wrong
* An install script that makes a backup, tests everything first and can be undone

## 🔬 How the rules are tested

1. Public recordings of real attack techniques are played through the original Wazuh 4.14 rule engine.
2. Part of them stays hidden from the people and agents who write the rules, by whole technique. Only those count for the score.
3. A rule scores only if it also stays quiet on recordings of normal days.
4. The standard rules take the same test, so you see before and after side by side.

## ⚠️ Good to know

* Always try new rules on a test server first. Every network has its own normal.
* These rules are XML for Wazuh 4. Wazuh 5 uses another format.
* The rules are written with the help of AI and checked by tests. Read them before you rely on them.

## 📄 Licence

[GPL 2.0](LICENSE), like the Wazuh rules that some of these are based on.

This is a community project. It is not made, checked or supported by Wazuh, Inc. Wazuh is a trademark of its owner.
