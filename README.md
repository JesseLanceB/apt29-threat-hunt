# APT29 Threat Hunt

Hunting through 196,081 Windows events from a public replay of MITRE's APT29 evaluation (Day 1) with KQL in Azure Data Explorer. The goal is to reconstruct the attack from the logs alone, prove each step with a query, and turn the findings into detections.

**Status:** in progress. Data is loaded and validated; the hunt is under way.

## Scenario

- In 2020, MITRE's ATT&CK Evaluations (Round 2) emulated [APT29](https://attack.mitre.org/groups/G0016/) (also known as Cozy Bear and The Dukes) against a small Windows domain.
- Roberto Rodriguez of the Open Threat Research Forge (OTRF) replayed the Day 1 scenario with full logging and published the logs in [Security-Datasets](https://github.com/OTRF/Security-Datasets/tree/master/datasets/compound/apt29) under the MIT License.
- The logs come from four Windows hosts in the `dmevals.local` domain: SCRANTON, NASHUA, NEWYORK and UTICA. Host roles are worked out during the hunt (see Findings).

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

- **The Windows Security log appears under two channel names,** `Security` and `security`. They are the same log, recorded with different capitalization by the collection pipeline. KQL's `==` is case-sensitive, so `where Channel == "Security"` would miss 266 of 447 process-creation events (about 60%). I use `=~` or `tolower()` for channel filters.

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
| 1 | | | Initial access: in progress | | |
| 2 | | | Execution and command and control: pending | | |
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

## Progress

- [x] Free Azure Data Explorer cluster created (Dec 9, 2026)
- [x] Data loaded with schema-on-read; rows and fields validated (Dec 9, 2026)
- [ ] Initial access found
- [ ] Execution, command and control, and discovery
- [ ] Privilege escalation and credential access
- [ ] Lateral movement and persistence
- [ ] Two detection rules written
- [ ] Write-up complete

## Lab notes

### Dec 9, 2026

Created the free cluster and the `Apt29Raw` table, then loaded the Day 1 file with an existing JSON mapping so the wizard couldn't drop fields. Validated 196,081 rows and 893 events with `CommandLine`, both matching the source file. Found the `Security`/`security` channel quirk while validating.

## Credits

- Dataset: [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) by Roberto Rodriguez, MIT License.
- Emulation plan: MITRE ATT&CK Evaluations, APT29 (Round 2).
