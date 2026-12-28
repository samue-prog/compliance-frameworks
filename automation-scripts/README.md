# Automated Control Testing & Audit Trail Reconstruction Scripts

This directory contains reusable **SQL Server (T-SQL)** and **Python (Pandas)** templates designed to automate Continuous Control Monitoring (CCM), forensic exception testing, and end-to-end audit trail reconstruction.

> **Disclaimer & Data Privacy Notice:** All table schemas, column names, and thresholds are generalized synthetic templates for educational and control-testing demonstration. Ensure all production data extracts comply with institutional confidentiality policies and the **Kenya Data Protection Act (2019)**.

## Script Inventory & Control Mapping

| Script | Test / Function | Mapped Control / Risk ID | Objective |
| :--- | :--- | :--- | :--- |
| `sql_control_testing_queries.sql` | **Test 1:** Employee–Vendor Cross-Match | `P2P-01` | Detect undisclosed conflicts of interest / shell vendors |
| `sql_control_testing_queries.sql` | **Test 2:** Rolling 7-Day Split PO Detection | `P2P-02` | Identify purchase order structuring below approval limits |
| `sql_control_testing_queries.sql` | **Test 3:** Duplicate & Near-Duplicate Invoices | `P2P-03` | Flag double billing or split-date invoice anomalies |
| `sql_control_testing_queries.sql` | **Test 4:** Vendor Bank Change vs. Payment Timing | `P2P-04` | Detect Business Email Compromise (BEC) or insider tampering |
| `sql_control_testing_queries.sql` | **Test 5:** Dormant Account Reactivation & Outflow | `FR-04` | Monitor unauthorized dormant account reactivation |
| `sql_control_testing_queries.sql` | **Test 6:** Multi-Account Syndicate Link Analysis | `FR-01` | Uncover mule networks sharing devices, IPs, or beneficiaries |
| `python_audit_trail_reconstructor.py` | End-to-End Trail & Velocity Profiler | `AML/TMS` | Reconstruct chronological fund flows and compute rolling velocity |