import { JsonDatabase } from "@patchpilot/core";
import { RecordTable } from "../../../components/RecordTable";
import { approvalFields } from "../../../components/record-fields";

export default function ApprovalsPage() {
  const rows = new JsonDatabase().read().approvals.map(approvalFields).reverse();
  return (
    <>
      <div className="topline">Phone Approval Gate</div>
      <h1>Approvals</h1>
      <section className="panel" style={{ marginTop: 24 }}>
        <RecordTable kind="approval" rows={rows} />
      </section>
    </>
  );
}
