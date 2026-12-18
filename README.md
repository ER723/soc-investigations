# SOC Investigations

Tier 1 SOC practice work by Anggasukmana Adisastra: email, alert and log investigations written up as short reports, the way a ticket would be handed to the next analyst.

## Reports

| ID | Report | Type | Verdict |
|---|---|---|---|
| Investigation 01 | [Phishing email posing as PayPal](reports/investigation-01.md) | Email header and body analysis (LetsDefend practice case) | Phishing, high confidence |
| Alert triage 01 | [Repeated failed sudo attempts](reports/alert-triage-01.md) | Alert triage in my own OSSEC lab | Benign (a test I ran); found and fixed a detection gap |
| Investigation 02 | [Web defacement (Splunk BOTS v1, scenario 1)](reports/botsv1-01-web-defacement/README.md) | Log investigation in Splunk on the public BOTS v1 training dataset; 19 of 19 answers matched the official ones | Web server compromised and defaced: scan, admin brute force, executable run through PHP |

## What each report contains

- A one-paragraph summary and a verdict
- What was examined, and a timeline
- Evidence, with indicators of compromise defanged (for example `example[.]com`, `hxxps://`); Investigation 02 uses a public 2016 training dataset and keeps its indicators as they appear
- Recommended actions, and what an analyst would escalate
- **What I did not do** (Investigation 02 has a Limitations section instead), so the limits of the work are clear

## Scope and honesty notes

- Investigation 01 is a practice sample from a training exercise (an old email), not a live incident. I did not open its link or landing page.
- Alert triage 01 was done on a lab VM I own, using failed logins I triggered myself.
- Investigation 02 uses Splunk's public BOTS v1 training dataset (attack-only data) in a local Splunk Enterprise install. Questions 111-113 were answered with outside sources (VirusTotal, OTX, WHOIS), and the report says where.
- Where I inferred something instead of confirming it, the report says so.

## Tools used

OSSEC HIDS and Kali Linux (lab), Mozilla Thunderbird and raw email headers, `grep` and `auth.log`; Splunk Enterprise (local VM), VirusTotal, AlienVault OTX and WhoisFreaks.
