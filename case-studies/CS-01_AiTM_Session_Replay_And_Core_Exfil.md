# Case Study CS-01: AiTM Session Replay & Core Banking Mass Exfiltration Investigation

> **Lab Scope & Sanitization Notice:** All network addresses (`198.51.100.45` — RFC 5737 TEST-NET-2; `192.168.50.88`, `10.100.4.12` — RFC 1918), principals, and transaction values below come strictly from synthetic telemetry produced in an isolated lab environment (`simulate_attack_campaign.py`).

---

## 1. Executive Summary

During a multi-stage simulated attack against a cooperative banking stack, an adversary bypassed perimeter rate checks via stolen session tokens (`MITRE ATT&CK T1550.004`) to initiate an unauthorized `$9,500.00 USD` API transfer, while a compromised temporary DBA session (`192.168.50.88`) extracted `4,850` rows from `CoreFinanciero.Socios_Clientes` (`MITRE ATT&CK T1530`). Left undetected, both events constitute severe financial fraud exposure and a reportable personal data breach under Ecuador's **LOPDP Art. 43** and **SEPS** operational risk rules.

---

## 2. Isolated Lab Topology

```mermaid
flowchart LR
    ATK["Simulated Adversary\n198.51.100.45 (RFC 5737)"] -->|Stage 1-2: Login & Transfer API| WAF["ModSecurity WAF + DPoP\nBancaWeb_WAF"]
    DBA["Compromised Support Host\n192.168.50.88 (RFC 1918)"] -->|Stage 3: SELECT_BULK 4,850 rows| DB[("SQL Core DB\nDDM + Audit")]
    WAF -->|JSON Telemetry| SENTINEL["Microsoft Sentinel\nKQL-01, KQL-02, KQL-05"]
    DB -->|SQLSecurityAuditEvents| SENTINEL
    SENTINEL -->|Matched Events| SOAR["FinSecOps SOAR\nsoc_auto_triage.py"]
    SOAR -->|SHA-256 + Merkle Root| DFIR["INCIDENT_REPORT_AUTO.md\nincident_bundle.stix.json"]
```

---

## 3. Attack Emulation & Sanitized Telemetry

Reproducible command executed in the local lab:

```bash
python 04-SOAR-and-Triage-Automation/simulate_attack_campaign.py
```

Raw sanitized log slice (`04-SOAR-and-Triage-Automation/mock_financial_logs.json`):

```json
[
  {
    "timestamp": "2026-10-16T22:52:09Z",
    "event_id": "AUTH-002",
    "source": "Financial_API_Gateway",
    "user": "socio_azuay_8841",
    "ip": "198.51.100.45",
    "country": "RU",
    "action": "API_TRANSFER_EXEC",
    "amount_usd": 9500.0,
    "mfa_validation": "BYPASSED_TOKEN_REPLAY",
    "dpop_proof_status": "MISSING_OR_STOLEN",
    "status": "FLAGGED_FRAUD",
    "mitre": "T1550.004"
  },
  {
    "timestamp": "2026-10-16T22:57:09Z",
    "event_id": "EXFIL-003",
    "source": "CoreBanking_DAM",
    "user": "dba_temp_support",
    "ip": "192.168.50.88",
    "action": "SELECT_BULK",
    "table": "Socios_Clientes",
    "rows_returned": 4850,
    "status": "ANOMALY_MASS_EXFILTRATION",
    "mitre": "T1530"
  }
]
```

* **Artifact SHA-256:** `6f6c5cca455c777abb7a10d4427f5810760f582ae0f7edeb66fa9b886f229299`
* **Merkle Root:** `0866f5b6306b4da96aa98653bceb6a1012ca57c1e04cbb139e2f48177b9d60e2`

---

## 4. Detection Logic & False-Positive Tuning

### Rule 1: Session Cookie Replay / ASN Drift (`05_AiTM_SessionHijack_DPoP_Bypass.kql`)

```kql
let SessionWindow = 2h;
let AllowedCountries = dynamic(["EC", "US"]);
SigninLogs
| where TimeGenerated >= ago(SessionWindow) and ResultType == 0
| project InitialLoginTime = TimeGenerated, UserPrincipalName = tolower(UserPrincipalName),
          SessionId = tostring(CorrelationId), InitialIP = IPAddress,
          InitialCountry = tostring(LocationDetails.countryOrRegion),
          InitialASN = tostring(AutonomousSystemNumber)
| join kind=inner (
    SigninLogs
    | where TimeGenerated >= ago(SessionWindow) and ResultType == 0
    | project ReplayTime = TimeGenerated, UserPrincipalName = tolower(UserPrincipalName),
              SessionId = tostring(CorrelationId), ReplayIP = IPAddress,
              ReplayCountry = tostring(LocationDetails.countryOrRegion),
              ReplayASN = tostring(AutonomousSystemNumber)
) on SessionId, UserPrincipalName
| where ReplayCountry != InitialCountry or (InitialASN != ReplayASN and ReplayCountry !in (AllowedCountries))
```

* **Tuning rationale:** Requiring `SessionId` reuse across distinct ASNs/countries suppresses noise from legitimate domestic mobile carrier IP handoffs within `EC` (`AllowedCountries`), while `01-Architecture-and-ZeroTrust/dpop-oauth2-hardening.conf` enforces RFC 9449 `DPoP` headers at the gateway.

### Rule 2: Mass Customer Table Extraction (`02_MassDataExfiltration_DB.kql`)

* **Threshold justification:** Setting `RowThreshold = 500` rows inside `bin(TimeGenerated, 5m)` separates normal branch lookup activity (`1–15` rows per customer view) from bulk extraction (`4,850` rows in `EXFIL-003`).
* **False-positive exclusions:** Excludes `AuthorizedServiceAccounts` (`svc_corebanking_prod`, `svc_seps_reporter`) used for scheduled nightly batch reconciliation and statutory SEPS reporting so automated jobs do not page the SOC.

---

## 5. Remediation & GRC Controls

1. **Immediate Containment (`soc_auto_triage.py`):**
   * Block `198.51.100.45` at ModSecurity WAF and hold pending SPI clearing transfer (`$9,500.00`).
   * Terminate active SQL SPID for `dba_temp_support` and disable the temporary AD/SQL principal.
   * Seal raw log evidence via SHA-256 + Merkle Tree root and export STIX 2.1 bundle for CTI sharing.
2. **Preventive Hardening:**
   * Enforce Dynamic Data Masking (`02-Database-Hardening-and-DAM/data-masking-lopdp.sql`) on `Cedula_Identidad` and `Numero_Cuenta` for support roles without `UNMASK`.
   * Enforce Row-Level Security (`row-level-security-rls.sql`) to scope support visibility strictly to assigned branch jurisdiction.
3. **Compliance Mapping:**
   * **ISO/IEC 27001:2022:** `A.8.11` (Data masking), `A.8.12` (DLP), `A.5.26` (Incident response), `A.5.28` (Collection of evidence).
   * **Ecuador LOPDP:** Art. 40 (technical protection measures) and Art. 43 breach assessment (`<= 72h` window to SPDP when PII confidentiality is compromised).
