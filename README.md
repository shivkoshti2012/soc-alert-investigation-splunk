# Project 1 — SOC Alert Investigation Using Splunk

## 1. Project Overview

This project demonstrates a practical Security Operations Center (SOC) investigation involving suspicious Windows authentication activity using Splunk Enterprise.

The objective is to investigate repeated failed login attempts, identify suspicious authentication patterns, correlate successful login events, examine account lockout activity, and prepare an incident investigation report.

**Project Type:** Hands-on Cybersecurity Training Project  
**Investigation Category:** SOC Monitoring and Incident Investigation  
**SIEM Tool:** Splunk Enterprise 10.6.1.1  
**Operating System:** Windows  
**Investigation Status:** Completed (Training Simulation)

> **Disclaimer:** This is a training simulation based on synthetic Windows Security event data. It does not represent a real company, actual attacker, or confirmed security incident.

---

## 2. Project Objectives

The primary objectives of this investigation are:

- Understand Windows Security authentication events.
- Identify repeated failed login attempts.
- Detect suspicious authentication activity against a user or service account.
- Investigate successful logins following repeated failures.
- Correlate authentication failures, successful logins, account lockouts, and logoff events.
- Build a chronological incident timeline.
- Assess potential security impact and severity.
- Recommend appropriate incident response and preventive measures.
- Develop practical Splunk Search Processing Language (SPL) skills.

---

## 3. Tools and Technologies

| Tool / Technology | Purpose |
|---|---|
| Splunk Enterprise 10.6.1.1 | SIEM-based event investigation |
| Splunk Search Processing Language (SPL) | Searching, filtering, and correlating security events |
| Windows Security Event Logs | Authentication activity analysis |
| Microsoft Excel | Reviewing and organizing event data |
| Visual Studio Code | Reviewing SPL queries and documentation |
| Windows 10/11 | Investigation environment |

---

## 4. Dataset Information and Provenance

### Included Training Dataset

File: `data/windows_security_events_training.csv`

The included dataset is a synthetic starter dataset generated specifically for this portfolio project.

It contains simulated Windows Security events, including:

| Event ID | Description |
|---|---|
| 4624 | Successful Logon |
| 4625 | Failed Logon |
| 4740 | Account Locked Out |
| 4634 | Account Logged Off |

The dataset contains simulated authentication activity involving:

- Service account: `svc_backup`
- Host: `DC-01`
- Source IP: `198.51.100.77`

The source IP belongs to the TEST-NET-2 documentation range (`198.51.100.0/24`). It is reserved for documentation and examples and does not identify a real attacker.

**Important:** This dataset is not downloaded from a third-party source and does not represent actual organizational telemetry.

### Optional Public Dataset Sources

For further practice with publicly available security telemetry, the following datasets can be explored:

**1. Splunk Boss of the SOC (BOTS) v1**

https://github.com/splunk/botsv1

This dataset provides security telemetry, including Windows Event Logs, Sysmon and network activity. The documented pre-indexed dataset is approximately 6.1 GB compressed, so check the available formats and storage requirements before downloading.

**2. EVTX-ATTACK-SAMPLES**

https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES

This repository contains Windows EVTX samples associated with different attack techniques. Selected samples can be used to practice Windows event analysis and digital forensics.

These public datasets are optional and were not used to produce the findings in the included synthetic training investigation.

---

## 5. Investigation Scenario

A simulated service account, `svc_backup`, experiences repeated authentication failures from a single source IP address.

The investigation aims to determine:

1. Whether repeated failed login attempts occurred.
2. Which account and host were targeted.
3. Whether a successful authentication occurred after the failures.
4. Whether an account lockout event was recorded.
5. Whether a logoff event followed the authentication activity.
6. Whether the overall pattern indicates potentially suspicious authentication behavior.

---

## 6. Investigation Methodology

The investigation was performed using Splunk Enterprise.

### Step 1: Data Import and Validation

- Imported the synthetic Windows Security CSV dataset into Splunk.
- Verified the event records and field extraction.
- Reviewed the available authentication event IDs.
- Confirmed that the dataset was searchable.

### Step 2: Failed Authentication Analysis

- Filtered Windows Event ID 4625.
- Identified repeated failures against `svc_backup`.
- Examined the source IP address and destination host.
- Aggregated the failed authentication attempts.

### Step 3: Successful Authentication Analysis

- Investigated Windows Event ID 4624.
- Identified a successful login for the same service account.
- Compared its timestamp with the earlier failed authentication attempts.

### Step 4: Account Lockout Investigation

- Investigated Windows Event ID 4740.
- Identified the account lockout event.
- Compared the lockout timestamp with the previous authentication activity.

### Step 5: Logoff Investigation

- Investigated Windows Event ID 4634.
- Identified the logoff event associated with the simulated account activity.

### Step 6: Timeline and Incident Assessment

- Correlated the authentication events chronologically.
- Compared suspicious activity with benign authentication activity.
- Assessed the potential severity.
- Documented findings and recommended incident response actions.

---

## 7. Key Investigation Findings

The investigation identified the following simulated activity:

| Indicator | Observed Result |
|---|---|
| Target account | `svc_backup` |
| Source IP | `198.51.100.77` |
| Destination host | `DC-01` |
| Failed login attempts | 10 |
| Successful login attempts | 1 |
| Account lockout events | 1 |
| Logoff events | 1 |

### Investigation Timeline

| Time (UTC) | Event ID | Activity |
|---|---|---|
| 09:10–09:28 | 4625 | Ten failed login attempts |
| 09:32 | 4624 | Successful login |
| 09:55 | 4740 | Account lockout |
| 10:05 | 4634 | Logoff event |

### Analytical Conclusion

The sequence of repeated failed authentication attempts followed by a successful login is consistent with possible password-guessing activity.

The account lockout event indicates that the simulated account lockout control was activated.

However, these records alone do not prove credential compromise. Additional information, such as account ownership, expected service activity, endpoint telemetry, and authentication context, would be necessary in a real investigation.

---

## 8. Detection Logic — Splunk SPL

The following searches demonstrate the detection and investigation techniques used in this project.

### Detection 1: Repeated Failed Login Attempts

```spl
source="windows_security_events_training.csv" host="training-lab" sourcetype="csv" EventID=4625
| stats count as Failed_Attempts values(TargetUserName) as Targeted_Accounts values(Computer) as Hosts by IpAddress
| where Failed_Attempts >= 5
| sort - Failed_Attempts
```

**Purpose:** Identify source IP addresses associated with five or more failed authentication attempts.

### Detection 2: Authentication Outcomes

```spl
source="windows_security_events_training.csv" host="training-lab" sourcetype="csv" TargetUserName="svc_backup"
(EventID=4625 OR EventID=4624 OR EventID=4740 OR EventID=4634)
| stats earliest(_time) as First_Event latest(_time) as Last_Event count by EventID Status
| convert ctime(First_Event) ctime(Last_Event)
| sort EventID
```

**Purpose:** Summarize the authentication events associated with the targeted service account.

### Detection 3: Successful Login Investigation

```spl
source="windows_security_events_training.csv" host="training-lab" sourcetype="csv"
TargetUserName="svc_backup" EventID=4624
| table _time TargetUserName IpAddress Computer LogonType Status EventDescription
```

**Purpose:** Identify successful authentication events for the targeted account.

### Detection 4: Source IP Activity Analysis

```spl
source="windows_security_events_training.csv" host="training-lab" sourcetype="csv"
IpAddress="198.51.100.77"
| stats count by TargetUserName EventID Status
| sort TargetUserName EventID
```

**Purpose:** Review the authentication activity associated with the simulated source IP address.

### Detection 5: Account Lockout Investigation

```spl
source="windows_security_events_training.csv" host="training-lab" sourcetype="csv"
TargetUserName="svc_backup" EventID=4740
| table _time EventID TargetUserName IpAddress Computer Status EventDescription
```

**Purpose:** Identify account lockout activity for the targeted service account.

> These searches use the source, host, and sourcetype values from the local training dataset import. They may need adjustment when using another dataset or Splunk ingestion configuration.

---

## 9. Severity Assessment

**Assigned Severity: High — Provisional (Training Simulation)**

Reasons for the provisional severity:

- Ten failed login attempts against a service account.
- Repeated attempts associated with a single source IP.
- Successful authentication following the failed attempts.
- Account lockout activity.
- Authentication activity involving a simulated domain controller.

The severity is provisional because the dataset does not establish whether the successful login was authorized or malicious.

A real SOC investigation would require additional validation before confirming an incident classification.

---

## 10. Recommended Incident Response Actions

If similar activity were identified in a real organization, the SOC analyst should consider:

### Investigation

1. Validate whether the successful login was authorized.
2. Contact the account owner or responsible system administrator.
3. Verify the source system and its ownership.
4. Review authentication events across other systems.
5. Check the account's permissions and privileges.

### Containment

6. Coordinate credential rotation if compromise is suspected.
7. Review service dependencies before disabling a service account.
8. Revoke active sessions or tokens where applicable.
9. Restrict suspicious source activity after validating the evidence and business impact.

### Further Investigation

10. Review Event ID 4672 for privileged logon activity.
11. Review Event ID 4688 for process creation.
12. Examine PowerShell logs, scheduled tasks, and service installation activity.
13. Investigate potential lateral movement and persistence.
14. Preserve relevant logs and document evidence handling.

### Prevention

15. Enforce strong, unique service-account credentials.
16. Apply least-privilege access controls.
17. Restrict unnecessary interactive logons for service accounts.
18. Implement MFA where applicable.
19. Configure alerts for repeated authentication failures followed by successful authentication.
20. Regularly review service-account permissions and activity.

---

## 11. Screenshots and Evidence

The `screenshots/` directory contains visual evidence captured during the practical Splunk investigation.

The screenshots document:

- Splunk authentication event timeline.
- Failed login detection.
- Event count summary.
- Password-guessing detection.
- Authentication event analysis.
- Complete incident timeline.

These screenshots provide evidence of the investigation workflow performed in Splunk Enterprise 10.6.1.1.

---

## 12. Project Structure

```text
project-1-soc-alert-investigation/
│
├── data/
│   └── windows_security_events_training.csv
│
├── screenshots/
│   ├── 01-authentication-event-timeline.png
│   ├── 02-repeated-failed-login-detection.png
│   ├── 02-event-count-summary.png
│   ├── 04-password-guessing-detection.png
│   └── 05-incident-timeline.png
│
├── detections.spl
├── incident-report.md
├── SOC_Incident_Report.docx
├── timeline.csv
└── README.md
```

The screenshot filenames above are illustrative. Refer to the actual filenames in the screenshots directory.

---

## 13. Skills Demonstrated

- Security Information and Event Management (SIEM)
- Splunk Enterprise
- Splunk Search Processing Language (SPL)
- Windows Security Event Log Analysis
- Authentication Monitoring
- Failed Login Detection
- Password-Guessing Activity Investigation
- Event Correlation
- Incident Timeline Development
- Incident Severity Assessment
- SOC Investigation and Documentation
- Basic Incident Response Recommendations

---

## 14. Limitations

- The investigation uses synthetic Windows Security event records.
- The source IP is documentation-only and does not identify a real attacker.
- No real endpoint, network, or organizational telemetry was investigated.
- No actual account compromise was established.
- The analysis is limited to the events available in the supplied dataset.
- Additional public telemetry and endpoint evidence would be required for a more comprehensive investigation.

---

## 15. Ethical Considerations

This project was performed strictly for educational and portfolio purposes.

No unauthorized systems were accessed, no real accounts were targeted, and no real organizational data was used.

The findings must not be presented as a real-world security incident or professional SOC employment experience.

---

## 16. Learning Outcomes

Through this project, I gained practical experience in:

- Importing and examining Windows authentication event data in Splunk.
- Writing SPL searches to identify repeated failed login attempts.
- Investigating successful authentication following repeated failures.
- Correlating multiple Windows Security Event IDs.
- Developing an incident timeline.
- Assessing suspicious authentication patterns.
- Preparing a structured SOC incident investigation report.

**Project Status:** Completed — Synthetic SOC Investigation Training Project.