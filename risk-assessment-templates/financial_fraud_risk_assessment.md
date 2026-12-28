# Financial Fraud Risk Assessment Template

**Assessment Period:** [YYYY-Q#]  
**Assessor / Lead Investigator:** [Name, CFE]  
**Objective:** Identify inherent fraud risks across payment channels, internal operations, and third-party ecosystems; evaluate control effectiveness; and define residual risk mitigation actions.

---

## 1. Risk Scoring Methodology
- **Likelihood (1–5):** 1 = Rare, 2 = Unlikely, 3 = Possible, 4 = Likely, 5 = Almost Certain
- **Impact (1–5):** Financial loss, regulatory penalty (CBK/FRC), & reputational impact
- **Inherent Risk Score** = `Likelihood × Impact` (1–25)
- **Control Effectiveness:** Strong (Reduces risk by 60%+), Moderate (30–59%), Weak (<30%)

---

## 2. Fraud Risk Register

| Risk ID | Fraud Typology / Scheme | Channel / Process | Inherent Likelihood | Inherent Impact | Inherent Score | Existing Preventive & Detective Controls | Control Rating | Residual Risk | Recommended Action / Analytics Rule |
| :--- | :--- | :--- | :---: | :---: | :---: | :--- | :---: | :---: | :--- |
| **FR-01** | Multi-account mule syndicates & rapid cash-out | Mobile & Digital Banking | 5 | 5 | **25 (Critical)** | Real-time velocity rules; device/beneficiary link analysis | Moderate | **High** | Deploy calibrated ML risk scoring & automated temporary hold rules |
| **FR-02** | Account Takeover (ATO) via SIM-swap / social engineering | Card & Mobile App | 4 | 5 | **20 (High)** | Step-up OTP; behavioral anomaly & geo-velocity checks | Moderate | **Medium** | Enforce device binding & anomalous login + transfer correlation |
| **FR-03** | Collusive vendor/procurement over-invoicing | Procurement & AP | 3 | 4 | **12 (Medium)** | 3-way PO matching; vendor master change audit logs | Moderate | **Medium** | Quarterly SQL duplicate-invoice & employee-vendor cross-match |
| **FR-04** | Insider abuse / unauthorized dormant account reactivation | Core Banking Operations | 3 | 5 | **15 (High)** | Maker-checker dual control; privileged access logging | Strong | **Low** | Daily automated alert on dormant account reactivation + immediate withdrawal |

---

## 3. Root Cause & Control Gap Summary
1. **Top Exposure:** `[Describe highest residual risk area]`
2. **Data & Monitoring Gaps:** `[e.g., Delayed batch feeds from third-party payment aggregators]`
3. **Remediation Owner & Target Date:** `[Owner | YYYY-MM-DD]`
