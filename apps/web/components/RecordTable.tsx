"use client";

import { ArrowUpRight, Check, Copy, X } from "lucide-react";
import { useMemo, useRef, useState } from "react";
import { PagedRows } from "./PaginatedTable";
import type { Fields } from "./record-fields";

const views = {
  receipt: {
    title: "Receipt details",
    headers: ["Receipt", "Action", "Actor", "Target", "Hash", "Previous"],
    styles: ["id", "", "", "list-trunc", "id-sm", "id-sm"],
    label: "Search receipts, actions, actors or hashes",
    empty: "No audit receipts yet."
  },
  approval: {
    title: "Approval details",
    headers: ["Approval ID", "Job", "Channel", "Sent", "Expires", "Status"],
    styles: ["id", "id", "", "list-trunc", "list-trunc", ""],
    label: "Search approvals, jobs, channels or status",
    empty: "No approval requests. Telegram remains unavailable until configured."
  }
} satisfies Record<string, { title: string; headers: Fields; styles: Fields; label: string; empty: string }>;

export function RecordTable({ kind, rows }: { kind: keyof typeof views; rows: Fields[] }) {
  const { title, headers, styles, label, empty } = views[kind];
  const labels = useMemo(() => rows.map(row => row.join(" ")), [rows]);
  const dialog = useRef<HTMLDialogElement>(null);
  const [active, setActive] = useState<Fields | null>(null);

  return (
    <>
      <PagedRows
        rows={rows}
        head={<tr>{headers.map(header => <th key={header} scope="col">{header}</th>)}</tr>}
        search={{ label, labels, columns: headers.length }}
        empty={<tr><td colSpan={headers.length} className="muted">{empty}</td></tr>}
        renderRow={row => (
          <tr key={row[0]}>
            {row.map((value, index) => (
              <td key={headers[index]} data-label={headers[index]}>
                {index === 0 ? (
                  <button className="record-open" type="button" aria-haspopup="dialog"
                    aria-label={`View ${kind} ${value}`} onClick={event => {
                      event.currentTarget.focus({ preventScroll: true });
                      setActive(row);
                      dialog.current?.showModal();
                      dialog.current?.scrollTo(0, 0);
                    }}>
                    <span className="id" title={value}>{value}</span>
                    <ArrowUpRight size={15} aria-hidden />
                  </button>
                ) : (
                  <span className={styles[index]} title={value}>
                    {styles[index] === "id-sm" ? value.slice(0, 10) : value}
                  </span>
                )}
              </td>
            ))}
          </tr>
        )}
      />
      <dialog className="record-sheet" aria-label={title} ref={dialog} onClose={() => setActive(null)}
        onClick={event => { if (event.target === dialog.current) dialog.current.close(); }}>
        <div>
          <header>
            <h2>{title}</h2>
            <button type="button" aria-label="Close details" onClick={() => dialog.current?.close()}>
              <X size={18} aria-hidden />
            </button>
          </header>
          {active && <RecordFields headers={headers} row={active} />}
        </div>
      </dialog>
    </>
  );
}

function RecordFields({ headers, row }: { headers: Fields; row: Fields }) {
  const [notice, setNotice] = useState("");
  const [copied, setCopied] = useState<number | null>(null);
  const latest = useRef(0);

  async function copy(index: number, value: string) {
    const request = ++latest.current;
    setNotice("");
    setCopied(null);
    try {
      await navigator.clipboard.writeText(value);
      if (request !== latest.current) return;
      setCopied(index);
      setNotice(`${headers[index]} copied`);
    } catch {
      if (request === latest.current) setNotice("Copy unavailable. Select the text to copy it manually.");
    }
  }

  return (
    <>
      <dl>
        {row.map((value, i) => (
          <div key={headers[i]}>
            <dt>{headers[i]}</dt>
            <dd>
              <span>{value}</span>
              <button type="button" aria-label={`Copy ${headers[i]}`} onClick={() => copy(i, value)}>
                {copied === i ? <Check size={16} aria-hidden /> : <Copy size={16} aria-hidden />}
              </button>
            </dd>
          </div>
        ))}
      </dl>
      <footer role="status">{notice || "Select a value or use its copy button."}</footer>
    </>
  );
}
