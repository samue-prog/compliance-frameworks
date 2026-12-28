"""
Audit Trail Reconstruction & Transaction Velocity Profiler
Author: Moturi Samwel Mauti, CFE
Repo:   github.com/samue-prog/compliance-frameworks

Purpose:
    Reconstructs chronological transaction trails across multiple channels,
    computes leak-free rolling transaction velocity features, and flags
    rapid pass-through / layering anomalies for forensic investigation or STR review.
"""

import pandas as pd
import numpy as np


def reconstruct_audit_trail(df: pd.DataFrame) -> pd.DataFrame:
    """
    Standardizes and sorts multi-channel transaction logs chronologically
    and computes cumulative balance / pass-through indicators per account.

    Expected columns:
        ['tx_id', 'account_id', 'tx_timestamp', 'channel',
         'tx_type', 'amount', 'counterparty_account', 'device_id']
    """
    trail = df.copy()
    trail["tx_timestamp"] = pd.to_datetime(trail["tx_timestamp"], utc=True)

    # Strict chronological sort for evidentiary chain-of-custody reconstruction
    trail = trail.sort_values(
        by=["account_id", "tx_timestamp", "tx_id"]
    ).reset_index(drop=True)

    # Signed flow for running net position reconstruction
    trail["signed_amount"] = np.where(
        trail["tx_type"].str.upper() == "CREDIT",
        trail["amount"],
        -trail["amount"],
    )
    trail["reconstructed_net_flow"] = trail.groupby("account_id")[
        "signed_amount"
    ].cumsum()

    # Time elapsed since prior transaction on the same account (in minutes)
    trail["mins_since_prev_tx"] = (
        trail.groupby("account_id")["tx_timestamp"]
        .diff()
        .dt.total_seconds()
        .div(60)
        .round(2)
    )

    return trail


def flag_rapid_layering_and_velocity(
    trail: pd.DataFrame,
    window: str = "24h",
    velocity_count_threshold: int = 5,
    pass_through_ratio_threshold: float = 0.85,
) -> pd.DataFrame:
    """
    Computes rolling transaction counts and credit-to-debit pass-through ratios
    to flag potential money-mule layering or rapid cash-out behavior.
    """
    indexed = trail.set_index("tx_timestamp")

    # Rolling 24h transaction count per account
    rolling_counts = (
        indexed.groupby("account_id")["amount"]
        .rolling(window)
        .count()
        .reset_index(name="tx_count_24h")
    )

    # Aggregate inflows vs outflows per account for pass-through check
    summary = (
        trail.assign(
            credit_amt=np.where(trail["tx_type"].str.upper() == "CREDIT", trail["amount"], 0.0),
            debit_amt=np.where(trail["tx_type"].str.upper() == "DEBIT", trail["amount"], 0.0),
        )
        .groupby("account_id", as_index=False)
        .agg(
            total_credits=("credit_amt", "sum"),
            total_debits=("debit_amt", "sum"),
            distinct_devices=("device_id", "nunique"),
            distinct_counterparties=("counterparty_account", "nunique"),
        )
    )

    summary["pass_through_ratio"] = np.where(
        summary["total_credits"] > 0,
        (summary["total_debits"] / summary["total_credits"]).round(4),
        0.0,
    )

    max_velocity = (
        rolling_counts.groupby("account_id", as_index=False)["tx_count_24h"]
        .max()
        .rename(columns={"tx_count_24h": "max_tx_24h"})
    )

    flagged = summary.merge(max_velocity, on="account_id", how="left")
    flagged["alert_reason"] = np.where(
        (flagged["max_tx_24h"] >= velocity_count_threshold)
        & (flagged["pass_through_ratio"] >= pass_through_ratio_threshold),
        "HIGH_VELOCITY_PASS_THROUGH_LAYERING",
        "NORMAL",
    )

    return flagged[flagged["alert_reason"] != "NORMAL"].sort_values(
        by="total_debits", ascending=False
    )


if __name__ == "__main__":
    # Synthetic demonstration dataset
    sample_data = pd.DataFrame(
        [
            {"tx_id": "TX01", "account_id": "ACC_101", "tx_timestamp": "2026-01-10 08:00:00", "channel": "RTGS", "tx_type": "CREDIT", "amount": 450000, "counterparty_account": "EXT_900", "device_id": "DEV_A"},
            {"tx_id": "TX02", "account_id": "ACC_101", "tx_timestamp": "2026-01-10 08:12:00", "channel": "MOBILE", "tx_type": "DEBIT", "amount": 110000, "counterparty_account": "MULE_1", "device_id": "DEV_A"},
            {"tx_id": "TX03", "account_id": "ACC_101", "tx_timestamp": "2026-01-10 08:25:00", "channel": "MOBILE", "tx_type": "DEBIT", "amount": 105000, "counterparty_account": "MULE_2", "device_id": "DEV_B"},
            {"tx_id": "TX04", "account_id": "ACC_101", "tx_timestamp": "2026-01-10 08:40:00", "channel": "CARD", "tx_type": "DEBIT", "amount": 100000, "counterparty_account": "ATM_04", "device_id": "DEV_B"},
            {"tx_id": "TX05", "account_id": "ACC_101", "tx_timestamp": "2026-01-10 09:05:00", "channel": "MOBILE", "tx_type": "DEBIT", "amount": 95000, "counterparty_account": "MULE_3", "device_id": "DEV_A"},
        ]
    )

    reconstructed = reconstruct_audit_trail(sample_data)
    print("=== Reconstructed Audit Trail ===")
    print(reconstructed[["tx_id", "account_id", "tx_timestamp", "tx_type", "amount", "reconstructed_net_flow", "mins_since_prev_tx"]])

    alerts = flag_rapid_layering_and_velocity(reconstructed)
    print("\n=== Flagged Accounts for STR / EDD Review ===")
    print(alerts)