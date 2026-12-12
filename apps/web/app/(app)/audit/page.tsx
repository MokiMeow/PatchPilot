import { JsonDatabase } from "@patchpilot/core";
import { RecordTable } from "../../../components/RecordTable";
import { receiptFields } from "../../../components/record-fields";

export default function AuditPage() {
  const rows = new JsonDatabase().read().auditReceipts.map(receiptFields).reverse();
  return (
    <>
      <div className="topline">Tamper-evident receipt hash chain</div>
      <h1>Audit Receipts</h1>
      <section className="panel" style={{ marginTop: 24 }}>
        <RecordTable kind="receipt" rows={rows} />
      </section>
    </>
  );
}
