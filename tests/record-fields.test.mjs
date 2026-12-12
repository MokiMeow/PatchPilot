import test from "node:test";
import assert from "node:assert/strict";
import { approvalFields, receiptFields } from "../apps/web/components/record-fields.ts";
import { tablePage } from "../apps/web/components/table-page.ts";

test("only the six visible fields are sent to the browser", () => {
  const fields = approvalFields({
    id: "example", remediationJobId: "job", channel: "telegram", createdAt: "start",
    expiresAt: "end", status: "pending", messageId: "omit", chatIdHash: "omit"
  });
  assert.deepEqual(fields, ["example", "job", "telegram", "start", "end", "pending"]);
  const receipt = receiptFields({
    id: "example", action: "saved", actorType: "user", targetType: "note", targetId: "A",
    receiptHash: "a".repeat(64), outputSummary: { label: "omit" }
  });
  assert.deepEqual(receipt, ["example", "saved", "user", "note:A", "a".repeat(64), "genesis"]);
});

test("a match beyond the visible hash prefix opens the correct row on a later page", () => {
  const rows = Array.from({ length: 30 }, (_, i) => receiptFields({
    id: "item-" + i, action: i % 2 ? "saved" : "read", actorType: "user",
    targetType: "note", targetId: "A", receiptHash: "a".repeat(60) + "abcd",
    previousReceiptHash: "b".repeat(60) + "dcba"
  }));
  const page = tablePage(rows, 12, 2, "saved ABCD dcba", rows.map(row => row.join(" ")));
  assert.equal(page.total, 15);
  assert.deepEqual(page.shown.map(row => row[0]), ["item-25", "item-27", "item-29"]);
  assert.equal(page.shown[0][5], "b".repeat(60) + "dcba");
});
