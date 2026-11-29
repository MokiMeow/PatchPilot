import crypto from "node:crypto";
import { id, now, type JsonDatabase } from "./database";
import { redactObject } from "./redaction";
import type { AuditReceipt } from "./types";
import type { SignedAttestation } from "./attestation";

export function hashReceipt(receipt: Omit<AuditReceipt, "receiptHash">): string {
  return crypto.createHash("sha256").update(JSON.stringify(receipt)).digest("hex");
}

export function createAuditReceipt(
  db: JsonDatabase,
  input: Omit<AuditReceipt, "id" | "createdAt" | "receiptHash" | "previousReceiptHash" | "redacted" | "changedFiles"> & {
    changedFiles?: string[];
    redacted?: boolean;
  },
  attestation?: SignedAttestation
): AuditReceipt {
  let created!: AuditReceipt;
  db.update((state) => {
    const previous = state.auditReceipts.at(-1);
    const safeInput = redactObject(input);
    if (attestation) {
      // The issuer sanitizes the statement before signing and computes the
      // digest and signature locally. Redacting them would break verification.
      safeInput.outputSummary = { ...safeInput.outputSummary as object, attestation };
    }
    const base: Omit<AuditReceipt, "receiptHash"> = {
      id: id("rec"),
      createdAt: now(),
      previousReceiptHash: previous?.receiptHash,
      changedFiles: input.changedFiles ?? [],
      redacted: input.redacted ?? true,
      ...safeInput
    };
    created = { ...base, receiptHash: hashReceipt(base) };
    state.auditReceipts.push(created);
  });
  return created;
}
