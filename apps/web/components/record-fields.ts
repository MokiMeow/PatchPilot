import type { ApprovalRequest, AuditReceipt } from "@patchpilot/core";

// This is the entire server-to-browser record. Keep internal fields out of
// both the detail view and the string used by the local search.
export type Fields = [string, string, string, string, string, string];

export function receiptFields(r: AuditReceipt): Fields {
  return [r.id, r.action, r.actorType, r.targetType + ":" + r.targetId,
    r.receiptHash, r.previousReceiptHash ?? "genesis"];
}

export function approvalFields(a: ApprovalRequest): Fields {
  return [a.id, a.remediationJobId, a.channel, a.createdAt, a.expiresAt, a.status];
}
