# SOC Incident Investigation Report
## Suspicious Authentication Activity and Possible Brute-Force Attempt

---

## 1. Case Information

| Field | Details |
|---|---|
| Case ID | SOC-TRN-2026-001 |
| Investigation Type | Authentication Failure and Suspicious Login Investigation |
| Classification | Training Simulation |
| Severity | High – Provisional |
| Status | Investigation Completed – Training Scenario |
| Dataset | `data/windows_security_events_training.csv` |
| SIEM Tool | Splunk Enterprise 10.6.1.1 |
| Investigated Account | `svc_backup` |
| Investigated Host | `DC-01` |
| Source IP (failed and successful logons) | `198.51.100.77` |
| Timestamp Convention | CSV timestamps treated as IST; UTC equivalents calculated using UTC+05:30 |

**Disclaimer:** This investigation uses synthetic Windows Security event records. It does not represent a real organization, user, attacker, or confirmed security incident.

---

## 2. Executive Summary

A simulated SOC investigation was conducted using Splunk Enterprise to identify and analyze suspicious authentication activity in Windows Security event records.

The investigation focused on the service account `svc_backup` on the host `DC-01`.

The analysis identified the following activity:

- Ten failed authentication attempts (Event ID 4625) against `svc_backup`.
- All ten failed attempts were associated with source IP address `198.51.100.77`.
- One successful authentication event (Event ID 4624) was recorded for the same account and source IP.
- One account-lockout event (Event ID 4740) was subsequently recorded.
- One logoff event (Event ID 4634) was identified.

The sequence of repeated authentication failures followed by successful authentication is consistent with possible password guessing or brute-force activity.

The account-lockout event indicates that an account protection mechanism was activated in the simulated environment.

The activity was assigned a provisional severity of **High** because repeated authentication failures against a service account were followed by a successful login.

However, the available evidence does not establish whether the successful authentication was authorized or malicious. Additional investigation would be required to confirm possible credential compromise.

---

## 3. Investigation Objectives

The investigation was performed with the following objectives:

1. Identify repeated failed authentication attempts.
2. Determine the targeted account and destination host.
3. Identify the source IP associated with the authentication attempts.
4. Detect successful authentication following repeated failures.
5. Investigate account-lockout and logoff events.
6. Correlate authentication events into a chronological timeline.
7. Assess the potential security implications.
8. Recommend appropriate incident response and preventive measures.

---

## 4. Tools and Data Sources

| Tool / Data Source | Purpose |
|---|---|
| Splunk Enterprise 10.6.1.1 | SIEM search, event analysis and correlation |
| Synthetic Windows Security Events CSV | Authentication and account activity investigation |
| Splunk Processing Language (SPL) | Detection queries and event correlation |
| Visual Studio Code | Reviewing and maintaining investigation queries and documentation |

### 4.1 Dataset Description

The investigation used:

`windows_security_events_training.csv`

The synthetic dataset contains simulated Windows Security events, including:

- Failed logons.
- Successful logons.
- Account lockouts.
- Logoff activity.
- Benign authentication activity for comparison.

The IP address `198.51.100.77` belongs to the TEST-NET-2 documentation range (`198.51.100.0/24`). It is reserved for documentation and examples and must not be interpreted as a real attacker address.

---

## 5. Windows Security Event IDs Investigated

| Event ID | Event Description | Investigation Relevance |
|---|---|---|
| 4624 | Successful Logon | Identifies successful authentication |
| 4625 | Failed Logon | Identifies unsuccessful authentication attempts |
| 4740 | Account Locked Out | Identifies account-lockout activity |
| 4634 | Account Logged Off | Identifies the end of a logon session |
| 4672 | Special Privileges Assigned to New Logon | Additional event recommended for privilege investigation |
| 4688 | Process Creation | Additional event recommended for endpoint investigation |

Event IDs 4672 and 4688 were not present in the supplied dataset. They are recommended for further investigation and were not treated as observed evidence.

---

## 6. Investigation and Technical Analysis

### 6.1 Detection of Repeated Failed Authentication Attempts

**Objective:** Identify accounts receiving multiple unsuccessful authentication attempts.

**Observed Evidence:**

| Attribute | Result |
|---|---|
| Target Account | `svc_backup` |
| Source IP | `198.51.100.77` |
| Destination Host | `DC-01` |
| Failed Attempts | 10 |
| Event ID | 4625 |

**Splunk SPL Query:**

```spl
source="windows_security_events_training.csv" host="training-lab" sourcetype="csv" EventID=4625
| stats count as Failed_Attempts values(TargetUserName) as Targeted_Accounts values(Computer) as Hosts by IpAddress
| where Failed_Attempts >= 5
| sort - Failed_Attempts
```

**Analysis:**

The query identified ten failed authentication attempts associated with `198.51.100.77`.

All ten attempts targeted the same service account, `svc_backup`, on `DC-01`.

Repeated authentication failures against one account may indicate password guessing, brute-force activity, a misconfigured service, or repeated incorrect credential usage.

Because the failures were followed by a successful authentication event, the activity warranted further investigation.

### 6.2 Detection of Successful Authentication Following Failed Attempts

**Objective:** Determine whether the targeted account was successfully authenticated after repeated failures.

**Observed Evidence:**

| Attribute | Result |
|---|---|
| Account | `svc_backup` |
| Source IP | `198.51.100.77` |
| Destination Host | `DC-01` |
| Successful Logins | 1 |
| Event ID | 4624 |
| Timestamp | 15:02 IST / 09:32 UTC |

**Splunk SPL Query:**

```spl
source="windows_security_events_training.csv" host="training-lab" sourcetype="csv"
TargetUserName="svc_backup" EventID=4624
| table _time TargetUserName IpAddress Computer LogonType Status EventDescription
```

**Analysis:**

One successful authentication event was recorded for `svc_backup` at 15:02 IST, following ten failed authentication attempts.

The successful login raises concern because an account was successfully authenticated after repeated failures.

This behavior can be consistent with successful password guessing or the use of valid credentials obtained through another method.

However, a successful authentication event alone does not establish unauthorized access.

The source system, account owner, authentication method, and expected service activity must be validated before confirming compromise.

### 6.3 Account Lockout Investigation

**Objective:** Determine whether the account-lockout mechanism was activated.

**Observed Evidence:**

| Attribute | Result |
|---|---|
| Account | `svc_backup` |
| Host | `DC-01` |
| Event ID | 4740 |
| Event Description | Account locked out |
| Timestamp | 15:25 IST / 09:55 UTC |
| IP Address Field | `DC-01` |

**Splunk SPL Query:**

```spl
source="windows_security_events_training.csv" host="training-lab" sourcetype="csv"
TargetUserName="svc_backup" EventID=4740
| table _time EventID TargetUserName IpAddress Computer Status EventDescription
```

**Analysis:**

The investigation identified one account-lockout event for `svc_backup`.

This indicates that the account-lockout control was activated in the simulated scenario.

The IP address field in this event contains `DC-01`. It should not be interpreted as the source IP of the failed authentication attempts.

The lockout may have restricted further authentication attempts, but the earlier successful login still requires validation.

### 6.4 Logoff Investigation

**Objective:** Determine whether a logoff event was recorded after the authentication activity.

**Observed Evidence:**

| Attribute | Result |
|---|---|
| Account | `svc_backup` |
| Host | `DC-01` |
| Event ID | 4634 |
| Event Description | Account logged off |
| Timestamp | 15:35 IST / 10:05 UTC |

**Splunk SPL Query:**

```spl
source="windows_security_events_training.csv" host="training-lab" sourcetype="csv"
TargetUserName="svc_backup" EventID=4634
| table _time EventID TargetUserName IpAddress Computer Status EventDescription
```

**Analysis:**

A logoff event was identified after the authentication activity.

This provides additional information about the simulated account session.

However, the logoff event does not independently establish whether the session was legitimate or malicious.

### 6.5 Authentication Outcome Analysis

**Objective:** Compare the number of successful, failed, and logoff events for the investigated account.

**Splunk SPL Query:**

```spl
source="windows_security_events_training.csv" host="training-lab" sourcetype="csv"
TargetUserName="svc_backup" IpAddress="198.51.100.77"
| stats count by TargetUserName EventID Status
| sort TargetUserName EventID
```

**Observed Results:**

| Event ID | Status | Count |
|---|---|---:|
| 4624 | Success | 1 |
| 4625 | Failure | 10 |
| 4634 | Logoff | 1 |

The account-lockout event is excluded from this particular query because its IP address field contains `DC-01`, not `198.51.100.77`.

---

## 7. Correlated Investigation Timeline

The following timeline was created by correlating the authentication and account activity events in Splunk.

| Sequence | Time (IST) | Time (UTC) | Event ID | Activity |
|---|---|---|---|---|
| 1 | 14:40–14:58 | 09:10–09:28 | 4625 | Ten failed login attempts |
| 2 | 15:02 | 09:32 | 4624 | Successful login |
| 3 | 15:25 | 09:55 | 4740 | Account lockout |
| 4 | 15:35 | 10:05 | 4634 | Logoff event |

### Timeline Correlation SPL

```spl
source="windows_security_events_training.csv" host="training-lab" sourcetype="csv"
TargetUserName="svc_backup"
(EventID=4625 OR EventID=4624 OR EventID=4740 OR EventID=4634)
| eval Activity=case(
    EventID=4625,"Failed login",
    EventID=4624,"Successful login",
    EventID=4740,"Account locked",
    EventID=4634,"Logoff"
)
| table _time Activity EventID TargetUserName IpAddress Computer Status EventDescription
| sort 0 _time
```

**Interpretation:**

The timeline shows a sequence of repeated failed authentication attempts, followed by successful authentication, an account-lockout event, and a logoff event.

The chronological relationship between these events is suspicious and warrants further investigation.

The timeline does not independently prove that the successful authentication was performed by an attacker.

---

## 8. Benign Authentication Activity Comparison

The dataset also contains authentication activity associated with another account.

**Observed Comparison:**

| Attribute | Result |
|---|---|
| Account | `m.rao` |
| Source IP | `10.10.5.44` |
| Failed Attempts | 2 |
| Successful Logins | 1 |

**Analysis:**

Two failed authentication attempts followed by a successful login may occur because of ordinary user error, such as entering an incorrect password.

The available evidence is insufficient to classify this activity as malicious.

This comparison demonstrates why SOC analysts should consider multiple factors, including:

- Authentication frequency.
- Account type and privileges.
- Source IP and device context.
- Successful authentication following failures.
- Historical account behavior.
- Business and service requirements.

A failed login should not automatically be classified as a security incident without considering its context.

---

## 9. Severity Assessment

**Assigned Severity: High – Provisional**

### 9.1 Reasons for Severity Assignment

The provisional High severity classification is based on the following observations:

1. Ten failed authentication attempts targeted a single service account.
2. The failed attempts were associated with the same source IP address.
3. A successful authentication occurred after the failed attempts.
4. The destination host was identified as `DC-01`.
5. An account-lockout event was subsequently recorded.

### 9.2 Evidence Limitations

The supplied dataset does not establish:

- Whether the account had administrative or privileged access.
- Whether the successful login was authorized.
- Whether the account was being used by a legitimate service.
- Whether MFA was enabled.
- Whether sensitive files or systems were accessed.
- Whether lateral movement or persistence occurred.
- Whether the activity caused any business impact.

Therefore, the severity remains provisional and should be reassessed when additional evidence becomes available.

---

## 10. Recommended Incident Response Actions

If similar activity were observed in a real organization, the SOC team should consider the following actions.

### 10.1 Immediate Investigation

1. Validate whether the successful login was expected and authorized.
2. Contact the account owner or responsible system administrator.
3. Identify the system associated with the source IP.
4. Review authentication events for the account across other systems.
5. Verify the privileges assigned to the service account.
6. Check whether the account is expected to perform network or interactive logons.

### 10.2 Containment

7. If compromise is suspected, coordinate credential rotation or account disablement with the system owner.
8. Review service dependencies before disabling a service account.
9. Revoke active sessions or tokens where applicable.
10. Restrict suspicious source activity only after validating the source and potential business impact.

### 10.3 Further Investigation

11. Review Event ID 4672 for privileged logon activity.
12. Review Event ID 4688 for suspicious process creation.
13. Examine PowerShell logs, scheduled tasks, and service installation events.
14. Investigate potential lateral movement and persistence.
15. Check for unusual access to sensitive resources.
16. Preserve relevant logs and maintain an investigation record.

### 10.4 Preventive Measures

17. Use strong, unique service-account credentials.
18. Apply least-privilege access controls.
19. Restrict unnecessary interactive logons for service accounts.
20. Implement MFA where applicable.
21. Configure SIEM alerts for repeated authentication failures followed by successful authentication.
22. Regularly review service-account activity and permissions.

---

## 11. Detection Logic and SIEM Queries

The investigation used Splunk Search Processing Language (SPL) to detect and correlate authentication events.

### Detection 1: Repeated Failed Login Attempts

```spl
source="windows_security_events_training.csv" host="training-lab" sourcetype="csv" EventID=4625
| bin _time span=10m
| stats count as Failed_Attempts by _time TargetUserName IpAddress
| where Failed_Attempts >= 5
| sort _time
```

**Purpose:** Identify accounts experiencing five or more failed authentication attempts within a ten-minute time bucket.

### Detection 2: Authentication Outcomes for the Suspicious Account

```spl
source="windows_security_events_training.csv" host="training-lab" sourcetype="csv"
TargetUserName="svc_backup" IpAddress="198.51.100.77"
| stats count by TargetUserName EventID Status
| sort TargetUserName EventID
```

**Purpose:** Compare failed, successful, and logoff events associated with the investigated account and source address.

### Detection 3: Complete Authentication Timeline

```spl
source="windows_security_events_training.csv" host="training-lab" sourcetype="csv"
TargetUserName="svc_backup"
(EventID=4625 OR EventID=4624 OR EventID=4740 OR EventID=4634)
| eval Activity=case(
    EventID=4625,"Failed login",
    EventID=4624,"Successful login",
    EventID=4740,"Account locked",
    EventID=4634,"Logoff"
)
| table _time Activity EventID TargetUserName IpAddress Computer Status EventDescription
| sort 0 _time
```

**Purpose:** Correlate the authentication and account activity into one chronological investigation timeline.

### Detection 4: Account Lockout Investigation

```spl
source="windows_security_events_training.csv" host="training-lab" sourcetype="csv"
TargetUserName="svc_backup" EventID=4740
| table _time EventID TargetUserName IpAddress Computer Status EventDescription
```

**Purpose:** Identify account-lockout activity independently of the source-IP filter.

---

## 12. Investigation Evidence and Screenshots

The following evidence should be maintained with the project:

| Evidence ID | Screenshot / Artifact | Purpose |
|---|---|---|
| E-01 | Repeated failed login detection results | Demonstrates detection of ten failed attempts |
| E-02 | Successful login event | Demonstrates successful authentication after failures |
| E-03 | Account lockout event | Demonstrates Event ID 4740 investigation |
| E-04 | Authentication outcome statistics | Demonstrates event counts and statuses |
| E-05 | Complete incident timeline | Demonstrates event correlation |
| E-06 | SPL detection queries | Maintains reproducible investigation logic |

All evidence relates to the synthetic training dataset.

---

## 13. Limitations and Investigation Constraints

1. The investigation was conducted using synthetic Windows Security events rather than production telemetry.
2. The source IP address is a reserved documentation address and is not a real attacker address.
3. No endpoint detection and response platform was used.
4. No live Active Directory environment was investigated.
5. The successful login was not independently validated against an account owner or system administrator.
6. No evidence of data exfiltration, lateral movement, persistence, or business impact was available.
7. Event IDs 4672 and 4688 were recommended for further analysis but were not present in the dataset.
8. The severity assessment is provisional and based only on the supplied evidence.

---

## 14. Conclusion

The investigation successfully demonstrated how Splunk Enterprise can be used to identify, analyze, and correlate suspicious authentication activity.

Ten failed authentication attempts were identified against the `svc_backup` service account, followed by one successful authentication event, an account-lockout event, and a logoff event.

The observed sequence is consistent with possible password-guessing or brute-force activity and warrants additional validation in a real security environment.

Through this exercise, the investigation demonstrated practical use of:

- SIEM searches and SPL.
- Windows Security Event ID analysis.
- Authentication failure detection.
- Successful-login correlation.
- Account-lockout investigation.
- Event timeline construction.
- Initial severity assessment.
- Incident response recommendations.

**Final Assessment:** Suspicious authentication activity identified – possible brute-force or password-guessing behavior. Unauthorized access not confirmed.

---

## 15. Project Classification and Disclaimer

**Project:** SOC Alert Investigation – Suspicious Authentication Activity

**Nature:** Self-directed cybersecurity portfolio project.

**Environment:** Local Splunk Enterprise installation using synthetic Windows Security event data.

**Purpose:** Demonstrate foundational SOC investigation, SIEM searching, event correlation, detection logic, and incident documentation skills.

This project is intended for educational and portfolio purposes. It must not be represented as a real organizational incident, production SOC experience, or investigation of an actual attacker.