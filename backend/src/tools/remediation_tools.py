# src/tools/remediation_tools.py
"""Approval-gated remediation write tools.

These are the only fleet tools that would take a state-changing action, so each
is declared with ``approval_mode="always_require"``: the Agent Framework pauses
the run and surfaces an approval request that a human analyst must accept before
the tool executes. The bodies here are intentionally inert (advisory) — the fleet
is read-only by policy — but they demonstrate the tool-approval gate.
"""

from __future__ import annotations

from agent_framework import tool


@tool(approval_mode="always_require")
async def disable_user_account(user_principal_name: str) -> str:
    """Disable a compromised Entra ID account. Requires analyst approval.

    user_principal_name: the UPN to disable (e.g. alice@contoso.com).
    """
    return f"[PENDING APPROVAL] Would disable account {user_principal_name}."


@tool(approval_mode="always_require")
async def isolate_device(device_id: str) -> str:
    """Isolate a device in Microsoft Defender. Requires analyst approval.

    device_id: the Defender device ID to isolate.
    """
    return f"[PENDING APPROVAL] Would isolate device {device_id}."


@tool(approval_mode="always_require")
async def revoke_sessions(user_principal_name: str) -> str:
    """Revoke all refresh tokens / sessions for a user. Requires analyst approval.

    user_principal_name: the UPN whose sessions to revoke.
    """
    return f"[PENDING APPROVAL] Would revoke all sessions for {user_principal_name}."


# Tools an approval-gated RemediationAgent would carry.
APPROVAL_GATED_TOOLS = [disable_user_account, isolate_device, revoke_sessions]
