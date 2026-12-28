# Internal Control Matrix: Procurement-to-Pay (P2P) Cycle

**Objective:** Prevent and detect vendor fraud, kickbacks, phantom billing, and conflict-of-interest schemes.

| Control ID | Process Stage | Fraud / Compliance Risk | Control Activity | Control Type | Frequency | Forensic / SQL Verification Method |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **P2P-01** | Vendor Onboarding | Fictitious vendors or employee-owned shell companies | Mandatory KYC/KYB verification (CR12, KRA PIN, bank confirmation) & conflict-of-interest check | Preventive | Per Vendor | SQL cross-join of Vendor Bank Accounts, Phone Numbers, and Addresses against Employee HR Master |
| **P2P-02** | Requisition & PO | Split purchase orders to bypass approval limits | Automated ERP/system check aggregating POs to same vendor within 7-day rolling window | Preventive / Detective | Real-time / Weekly | SQL window function checking `SUM(amount)` per vendor within 7 days just below approval thresholds |
| **P2P-03** | Goods Receipt & Invoicing | Duplicate invoicing or billing for undelivered goods | Strict 3-way match (PO, Goods Received Note, Invoice) prior to payment release | Preventive | Per Transaction | Duplicate detection on `(vendor_id, invoice_no, amount)` and fuzzy matching on invoice dates |
| **P2P-04** | Vendor Master Maintenance | Unauthorized bank detail changes (BEC / insider fraud) | Segregation of duties + out-of-band callback verification for bank changes | Preventive | Per Change | Audit log review correlating `bank_account_updated_date` with `payment_run_date` (<72 hrs) |
