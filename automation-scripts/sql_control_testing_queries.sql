/* ============================================================================
   AUTOMATED CONTROL TESTING & FORENSIC EXCEPTION QUERIES (SQL SERVER / T-SQL)
   Author: Moturi Samwel Mauti, CFE
   Repo:   github.com/samue-prog/compliance-frameworks
   ============================================================================ */

/* ----------------------------------------------------------------------------
   TEST 1 [Control P2P-01]: Employee-Vendor Conflict of Interest Cross-Match
   Objective: Identify vendors sharing bank accounts, phone numbers, tax PINs,
              or physical addresses with internal employees.
   ---------------------------------------------------------------------------- */
SELECT 
    v.vendor_id,
    v.vendor_name,
    e.employee_id,
    e.full_name AS employee_name,
    e.department,
    CASE 
        WHEN v.bank_account_no = e.bank_account_no THEN 'Shared Bank Account'
        WHEN v.phone_number = e.phone_number       THEN 'Shared Phone Number'
        WHEN v.tax_pin = e.tax_pin                 THEN 'Shared Tax PIN'
        WHEN v.address = e.residential_address     THEN 'Shared Address'
    END AS conflict_indicator,
    v.onboarding_date
FROM dbo.vendor_master v
INNER JOIN dbo.employee_master e
    ON  (v.bank_account_no = e.bank_account_no AND v.bank_account_no IS NOT NULL)
    OR  (v.phone_number = e.phone_number       AND v.phone_number IS NOT NULL)
    OR  (v.tax_pin = e.tax_pin                 AND v.tax_pin IS NOT NULL)
    OR  (v.address = e.residential_address     AND v.address IS NOT NULL)
WHERE v.status = 'ACTIVE';


/* ----------------------------------------------------------------------------
   TEST 2 [Control P2P-02]: Split Purchase Order (Structuring) Detection
   Objective: Flag multiple POs raised to the same vendor within a 7-day window
              where individual POs fall below an approval threshold (e.g., 500,000)
              but their combined total exceeds it.
   ---------------------------------------------------------------------------- */
DECLARE @ApprovalThreshold DECIMAL(18,2) = 500000.00;

WITH RollingPOs AS (
    SELECT 
        po1.po_number,
        po1.vendor_id,
        po1.created_by,
        po1.po_date,
        po1.po_amount,
        COUNT(po2.po_number) AS po_count_7d,
        SUM(po2.po_amount)   AS rolling_7d_total
    FROM dbo.purchase_orders po1
    INNER JOIN dbo.purchase_orders po2
        ON  po1.vendor_id = po2.vendor_id
        AND po2.po_date BETWEEN DATEADD(DAY, -7, po1.po_date) AND po1.po_date
    WHERE po1.po_amount < @ApprovalThreshold
      AND po2.po_amount < @ApprovalThreshold
    GROUP BY 
        po1.po_number, po1.vendor_id, po1.created_by, po1.po_date, po1.po_amount
)
SELECT 
    po_number,
    vendor_id,
    created_by,
    po_date,
    po_amount,
    po_count_7d,
    rolling_7d_total
FROM RollingPOs
WHERE po_count_7d >= 2
  AND rolling_7d_total >= @ApprovalThreshold
ORDER BY rolling_7d_total DESC;


/* ----------------------------------------------------------------------------
   TEST 3 [Control P2P-03]: Duplicate & Near-Duplicate Invoice Detection
   Objective: Detect exact duplicate invoice numbers or identical amounts paid
              to the same vendor within a 3-day window.
   ---------------------------------------------------------------------------- */
SELECT 
    i1.vendor_id,
    i1.invoice_id       AS primary_invoice_id,
    i2.invoice_id       AS suspect_duplicate_id,
    i1.invoice_number   AS primary_invoice_no,
    i2.invoice_number   AS suspect_invoice_no,
    i1.invoice_amount,
    i1.invoice_date     AS primary_date,
    i2.invoice_date     AS suspect_date,
    DATEDIFF(DAY, i1.invoice_date, i2.invoice_date) AS days_apart
FROM dbo.ap_invoices i1
INNER JOIN dbo.ap_invoices i2
    ON  i1.vendor_id = i2.vendor_id
    AND i1.invoice_id < i2.invoice_id
    AND i1.invoice_amount = i2.invoice_amount
WHERE i1.invoice_number = i2.invoice_number
   OR ABS(DATEDIFF(DAY, i1.invoice_date, i2.invoice_date)) <= 3;


/* ----------------------------------------------------------------------------
   TEST 4 [Control P2P-04]: Vendor Bank Detail Change Prior to Payment Run
   Objective: Detect potential Business Email Compromise (BEC) or insider
              manipulation where bank details change < 72 hours before payout.
   ---------------------------------------------------------------------------- */
SELECT 
    al.vendor_id,
    al.changed_by_user,
    al.change_timestamp,
    al.old_bank_account,
    al.new_bank_account,
    p.payment_id,
    p.payment_date,
    p.payment_amount,
    DATEDIFF(HOUR, al.change_timestamp, p.payment_date) AS hours_between_change_and_pay
FROM dbo.vendor_audit_log al
INNER JOIN dbo.ap_payments p
    ON al.vendor_id = p.vendor_id
WHERE al.field_changed = 'BANK_ACCOUNT'
  AND p.payment_date >= al.change_timestamp
  AND DATEDIFF(HOUR, al.change_timestamp, p.payment_date) <= 72
ORDER BY p.payment_amount DESC;


/* ----------------------------------------------------------------------------
   TEST 5 [Risk FR-04]: Dormant Account Reactivation & Immediate High Outflow
   Objective: Flag accounts reactivated after >= 180 days of dormancy that
              experience rapid debit/withdrawal activity within 48 hours.
   ---------------------------------------------------------------------------- */
WITH ReactivatedAccounts AS (
    SELECT 
        account_id,
        customer_id,
        reactivated_by,
        approved_by,
        reactivation_timestamp,
        days_dormant_prior
    FROM dbo.account_status_log
    WHERE previous_status = 'DORMANT'
      AND new_status = 'ACTIVE'
      AND days_dormant_prior >= 180
)
SELECT 
    r.account_id,
    r.customer_id,
    r.reactivated_by,
    r.approved_by,
    r.reactivation_timestamp,
    t.transaction_id,
    t.channel,
    t.tx_timestamp,
    t.amount,
    DATEDIFF(HOUR, r.reactivation_timestamp, t.tx_timestamp) AS hours_after_reactivation
FROM ReactivatedAccounts r
INNER JOIN dbo.core_transactions t
    ON r.account_id = t.account_id
WHERE t.tx_type = 'DEBIT'
  AND t.tx_timestamp BETWEEN r.reactivation_timestamp 
                         AND DATEADD(HOUR, 48, r.reactivation_timestamp)
  AND t.amount >= 50000.00
ORDER BY t.amount DESC;


/* ----------------------------------------------------------------------------
   TEST 6 [Risk FR-01 / TMS]: Multi-Account Fraud Syndicate Link Analysis
   Objective: Reconstruct hidden networks by identifying shared devices, IPs,
              or common destination beneficiaries across distinct customer IDs.
   ---------------------------------------------------------------------------- */
WITH SharedInfrastructure AS (
    SELECT 
        device_fingerprint,
        ip_address,
        beneficiary_account,
        COUNT(DISTINCT source_account_id) AS linked_accounts_count,
        COUNT(transaction_id)             AS total_tx_count,
        SUM(amount)                       AS total_flow_value,
        MIN(tx_timestamp)                 AS first_seen,
        MAX(tx_timestamp)                 AS last_seen
    FROM dbo.digital_channel_transactions
    WHERE tx_timestamp >= DATEADD(DAY, -30, GETDATE())
    GROUP BY device_fingerprint, ip_address, beneficiary_account
    HAVING COUNT(DISTINCT source_account_id) >= 3
)
SELECT 
    si.device_fingerprint,
    si.ip_address,
    si.beneficiary_account,
    si.linked_accounts_count,
    si.total_tx_count,
    si.total_flow_value,
    si.first_seen,
    si.last_seen
FROM SharedInfrastructure si
ORDER BY si.linked_accounts_count DESC, si.total_flow_value DESC;
