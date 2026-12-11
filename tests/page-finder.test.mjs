import assert from "node:assert/strict";
import { test } from "node:test";
import { matchingPages } from "../apps/web/components/page-finder.ts";

const pages = [
  ["/dashboard", "Watch Commander"], ["/watch", "Watch Mode"],
  ["/approvals", "Approvals"], ["/approval-queue", "Approval Queue"],
  ["/audit", "Audit Receipts"]
];

test("searches visible words and route names without changing menu order", () => {
  assert.deepEqual(matchingPages(pages, "   "), pages);
  assert.deepEqual(matchingPages(pages, "  quE   appr "), [pages[3]]);
  assert.deepEqual(matchingPages(pages, "dashboard"), [pages[0]]);
  assert.deepEqual(matchingPages(pages, "eipt"), [pages[4]]);
  assert.deepEqual(matchingPages(pages, "watch"), pages.slice(0, 2));
  assert.deepEqual(matchingPages(pages, "no result"), []);
});

test("ranks an exact title ahead of a prefix without mutating the source", () => {
  const menu = [...pages, ["/approval", "Approval"]];
  assert.deepEqual(matchingPages(menu, "approval"), [menu[5], menu[2], menu[3]]);
  assert.equal(menu[0][1], "Watch Commander");
});
