# APT29 Threat Hunt

Hunting through 196,081 Windows events from a public replay of MITRE's APT29 evaluation (Day 1) with KQL in Azure Data Explorer. The goal is to reconstruct the attack from the logs alone, prove each step with a query, and turn the findings into detections.

**Status:** in progress. Data is loaded and validated; the hunt is under way.

## Scenario

- In 2020, MITRE's ATT&CK Evaluations (Round 2) emulated [APT29](https://attack.mitre.org/groups/G0016/) (also known as Cozy Bear and The Dukes) against a small Windows domain.
- Roberto Rodriguez of the Open Threat Research Forge (OTRF) replayed the Day 1 scenario with full logging and published the logs in [Security-Datasets](https://github.com/OTRF/Security-Datasets/tree/master/datasets/compound/apt29) under the MIT License.
- The logs come from four Windows hosts in the `dmevals.local` domain: SCRANTON, NASHUA, NEWYORK and UTICA.

| Host | Role (from the logs) | How I know |
| --- | --- | --- |
| NEWYORK | Domain controller | Only host logging Kerberos ticket requests (4768, 4769) |
| SCRANTON | Workstation of user `pbeesly`; first compromised host | Two-thirds of all events (131,119); initial access happened here |
| NASHUA, UTICA | Still being worked out | |

## Environment

| Component | Detail |
| --- | --- |
| Data | `apt29_evals_day1_manual`: Day 1 host logs, one 367 MB JSON file, 196,081 events covering about 33 minutes |
| Platform | Azure Data Explorer free cluster (no Azure subscription, no cost) |
| Language | KQL (Kusto Query Language), the same language used in Microsoft Sentinel and Defender XDR |
| Log sources | Sysmon (~68%), Windows Security (~25%), PowerShell (~6%), other (<1%) |

## How the data was loaded

The Azure Data Explorer upload wizard builds table columns from a sample at the top of the file. In this dataset, the first 100 events contain 88 different fields, but the whole file has 388. Fields such as `CommandLine`, `ParentImage` and `ScriptBlockText` first appear later, so the wizard would have dropped them silently while still reporting success.

To avoid that, I used **schema-on-read**: a table with one `dynamic` column that stores each event whole, plus a JSON ingestion mapping (`"Path":"$"`) that sends the full record into it. Fields are pulled out at query time. Commands: [`kql/00-setup-and-validation.kql`](kql/00-setup-and-validation.kql).

**Validation against the source file:**

| Check | Result | What it proves |
| --- | --- | --- |
| Row count | 196,081 | No events were lost |
| Events with `CommandLine` | 893 (Sysmon 1: 446; Security 4688: 181 + 266) | No fields were lost inside events |

## Data-quality notes

- **The Windows Security log appears under two channel names,** `Security` and `security`. They are the same log, recorded with different capitalization by the collection pipeline. KQL's `==` is case-sensitive, so `where Channel == "Security"` would miss 266 of 447 process-creation events (about 60%). My `Apt29()` parser function lowercases every channel name once, so every query gets it right.
- **Two PowerShell channels are not a duplicate.** `Microsoft-Windows-PowerShell/Operational` (where Event 4104 script blocks live) and `Windows PowerShell` (the older classic log) are different logs. A similar name doesn't always mean the same log, so I check before merging.

## Hunt method

I hunt by assuming breach: the attacker is already in, and the job is to find the evidence. Each finding goes through the same loop:

1. **Hypothesis:** a testable guess about what the attacker did.
2. **Query:** the smallest KQL that tests it.
3. **Evidence:** what came back, and whether it's normal.
4. **Pivot:** follow one detail (a `ProcessGuid`, a file, a time) to the next event.
5. **Record:** add the step to the timeline, mapped to MITRE ATT&CK.

## Findings timeline

| # | Time (UTC) | Host | What happened | Evidence | ATT&CK |
| --- | --- | --- | --- | --- | --- |
| 1 | 02:55:57 | SCRANTON | User `pbeesly` ran `C:\ProgramData\victim\[U+202E]cod.3aka3.scr`, a screensaver executable whose right-to-left override character makes it display as `rcs.3aka3.doc` | Sysmon 1, parent `explorer.exe` ([query](kql/02-initial-access.kql)) | T1204.002 User Execution: Malicious File; T1036.002 Right-to-Left Override |
| 2 | 02:56:02 | SCRANTON | 5 seconds later, the `.scr` connected out to `192.168.0.5:1234`, then started `cmd.exe` with a hidden (headless) console: a reverse shell. At 02:57:01 it wrote `Downloads\monkey.png` (purpose not yet known) | Sysmon 3 and 1, pivot on `ProcessGuid` ([query](kql/02-initial-access.kql)) | T1059.003 Windows Command Shell; T1571 Non-Standard Port |
| 3 | | | Discovery: pending | | |
| 4 | | | Privilege escalation: pending | | |
| 5 | | | Credential access: pending | | |
| 6 | | | Lateral movement: pending | | |
| 7 | | | Persistence: pending | | |
| 8 | | | Collection and exfiltration: pending | | |

## Detections built from this hunt

Two detection rules will be written from the findings, with their KQL in `kql/`.

## Lessons

1. **Validate before you hunt.** Check rows and key fields against the source after every load. A success message doesn't prove the data is complete.
2. **Know your data's quirks before you filter.** One capitalization difference would have hidden 60% of the Security log's process events.
3. **A suspicious name is a lead; behaviour is the proof.** The odd file name pointed to the `.scr`, but what proved it malicious was an outbound connection 5 seconds after launch, followed by a hidden command shell.
4. **System32 isn't automatically safe.** It's protected from normal users, not from an attacker who already has admin rights. A non-standard `hostui.bat` in System32 is an open lead.

## Progress

- [x] Free Azure Data Explorer cluster created (Dec 9, 2026)
- [x] Data loaded with schema-on-read; rows and fields validated (Dec 9, 2026)
- [x] Parser function built; host roles identified (Dec 13, 2026)
- [x] Initial access found and first command-and-control traced (Dec 13, 2026)
- [ ] Execution and discovery
- [ ] Privilege escalation and credential access
- [ ] Lateral movement and persistence
- [ ] Two detection rules written
- [ ] Write-up complete

## Lab notes

### Dec 9, 2026

Created the free cluster and the `Apt29Raw` table, then loaded the Day 1 file with an existing JSON mapping so the wizard couldn't drop fields. Validated 196,081 rows and 893 events with `CommandLine`, both matching the source file. Found the `Security`/`security` channel quirk while validating.

### Dec 13, 2026

Built the `Apt29()` parser function, which lowercases channel names once and exposes the most-used fields. Mapped the hosts: NEWYORK is the domain controller (the only host issuing Kerberos tickets), and SCRANTON holds two-thirds of all events. Hunted for initial access by looking for processes launched by `explorer.exe`, and found the disguised `.scr`. Pivoting on its `ProcessGuid` showed an outbound connection to `192.168.0.5:1234` within 5 seconds and a hidden `cmd.exe`: a reverse shell. Open leads: `monkey.png` in Downloads, and `hostui.bat` in System32.

## Credits

- Dataset: [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) by Roberto Rodriguez, MIT License.
- Emulation plan: MITRE ATT&CK Evaluations, APT29 (Round 2).
