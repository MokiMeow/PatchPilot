import { test } from "node:test";
import assert from "node:assert/strict";
import { tablePage } from "../apps/web/components/table-page.ts";

test("matches every term across pages, preserving source order", () => {
  const rows = [1, 2, 3, 4];
  const labels = ["sent A", "pending A", "sent B", "A SENT"];
  const page = tablePage(rows, 1, 2, "  sent   a ", labels);
  assert.deepEqual(page.shown, [4]);
  assert.equal(page.total, 2);
  assert.deepEqual(tablePage(rows, 1, 2, "", labels).shown, [2]);
  assert.deepEqual(tablePage(rows, 1, 2, "absent", labels).shown, []);
});

test("bounded navigation and safe page sizes", () => {
  const rows = Array.from({ length: 10000 }, (_, i) => i);
  assert.deepEqual(tablePage(rows, 1, 500, "").numbers, [1, 499, 500, 501, 10000]);
  assert.equal(tablePage(rows, 0, 1, "").shown.length, 12);
  assert.equal(tablePage([], 12, 9, "").current, 1);
});
