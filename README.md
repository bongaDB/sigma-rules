# Sigma Rules — MITRE ATT&CK Mapped

A set of [Sigma](https://github.com/SigmaHQ/sigma) detection rules mapped to
specific MITRE ATT&CK techniques, organised by tactic. Every rule carries
`title`, `id`, `status`, `logsource`, `detection`, `falsepositives`, `level`,
and `attack.*` tags.

12 rules across 5+ techniques and 4 tactics.

## Rules

| Rule | Technique | Logsource | Detects |
| --- | --- | --- | --- |
| Kerberoasting via TGS Request (RC4) | T1558.003 | windows / security (4769) | RC4 service-ticket requests for user SPNs (Kerberoasting) |
| LSASS Memory Access | T1003.001 | windows / process_access (Sysmon 10) | Suspicious handle to lsass.exe with memory-read access |
| LSASS Dump via comsvcs.dll | T1003.001 | windows / process_creation | `rundll32 comsvcs.dll MiniDump` LSASS dump |
| DCSync Replication Request | T1003.006 | windows / security (4662) | Directory replication rights used by a non-DC account |
| Scheduled Task Created (event) | T1053.005 | windows / security (4698) | Scheduled task registration via event log |
| Scheduled Task via schtasks.exe | T1053.005 | windows / process_creation | `schtasks /create` from the command line |
| SMB Admin Share Access | T1021.002 | windows / security (5140) | Access to ADMIN$ / C$ (lateral movement precursor) |
| Network Logon w/ NTLM | T1021.002 | windows / security (4624 type 3) | NTLM network logons (credential reuse / lateral) |
| RDP Remote Interactive Logon | T1021.001 | windows / security (4624 type 10) | Successful RDP logon |
| Remote Exec via WMI Provider Host | T1021.006 | windows / process_creation | Child process of WmiPrvSE.exe (wmiexec-style) |
| User Account Created | T1136.001 | windows / security (4720) | New local/domain account creation |
| Member Added to Admin Group | T1136.001 / T1098 | windows / security (4732) | Account added to Administrators / RDP Users |

Folder layout follows ATT&CK tactics:

```
rules/
├── credential-access/   # T1558, T1003
├── execution/           # T1053
├── lateral-movement/    # T1021
└── persistence/         # T1136
```

## Validation

```bash
pip install -r requirements.txt
./check.sh
```

`check.sh` runs `sigma check` over all rules. With network access it validates
everything **including ATT&CK tags** (the `attacktag` validator fetches MITRE
data); offline it falls back to the full validator set minus that one online
check and says so.

All rules pass `sigma check` (0 errors, 0 condition errors, 0 issues) and
convert cleanly to Splunk and Elasticsearch (see below).

## Converting with sigma-cli

### Splunk

```bash
# single rule
sigma convert -t splunk -p splunk_windows rules/credential-access/kerberoasting_4769_rc4.yml

# whole repo
sigma convert -t splunk -p splunk_windows rules/
```

Example output (Kerberoasting rule):

```spl
source="WinEventLog:Security" EventCode=4769 TicketOptions="0x40810000" TicketEncryptionType="0x17" NOT (ServiceName IN ("*$", "krbtgt"))
```

### Elasticsearch / ELK

The ELK backend target is `lucene` (Lucene query strings); use the ECS Windows
pipeline so fields map to ECS:

```bash
sigma convert -t lucene -p ecs_windows rules/credential-access/kerberoasting_4769_rc4.yml
```

Example output:

```
winlog.channel:Security AND event.code:4769 AND winlog.event_data.TicketOptions:0x40810000 AND winlog.event_data.TicketEncryptionType:0x17 AND (NOT service.name:(*$ OR krbtgt))
```

Other useful targets: `-t esql` / `-t eql` for Elasticsearch ES|QL / EQL,
`-t elastalert` for ElastAlert.

## Notes & caveats

- **Status is `experimental`** on every rule — tune `filter_*` blocks and
  `level` to your environment before alerting on them.
- Event-log rules (`service: security`) assume the relevant **audit policies are
  enabled** (e.g. Kerberos service-ticket auditing for 4769, Directory Service
  Access for 4662, Detailed File Share for 5145). Process/`process_access` rules
  assume **Sysmon** (or an EDR exposing equivalent fields).
- Several rules (4698 scheduled task, 4720 account creation, 4624 RDP) are
  intentionally **low level / high volume** — they are meant for correlation and
  hunting, not standalone paging. Baseline first.
- ATT&CK technique IDs were set by hand; `check.sh` validates them online via the
  `attacktag` validator when MITRE data is reachable.

## License

Detection content released under the
[Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/Detection-Rule-License),
consistent with SigmaHQ.
