"use client";

import { Search } from "lucide-react";
import { tablePage } from "./table-page";
import { useRef, useState, type ReactNode } from "react";

type TableProps = {
  head: ReactNode;
  pageSize?: number;
  empty?: ReactNode;
};

export function PaginatedTable(props: TableProps & { rows: ReactNode[] }) {
  return <PagedRows {...props} renderRow={row => row} />;
}

// Server-rendered tables pass through unchanged. Data-backed tables create
// React elements only for the current page, after matching the full data set.
export function PagedRows<T>({
  head,
  rows,
  renderRow,
  pageSize = 12,
  search,
  empty
}: TableProps & {
  rows: T[];
  renderRow: (row: T) => ReactNode;
  search?: { label: string; labels: string[]; columns: number };
}) {
  const [page, setPage] = useState(1);
  const [query, setQuery] = useState("");
  const [filteredPage, setFilteredPage] = useState(1);
  const input = useRef<HTMLInputElement>(null);
  const filtering = Boolean(query.trim());
  const navigate = filtering ? setFilteredPage : setPage;
  const { total, pages, current, start, shown, numbers } = tablePage(
    rows, pageSize, filtering ? filteredPage : page, query, search?.labels
  );

  return (
    <>
      {search && rows.length > 0 && (
        <div className="table-tools">
          <label className="table-search">
            <Search size={16} aria-hidden="true" />
            <input ref={input} type="search" aria-label={search.label} placeholder="Search all pages"
              value={query} onChange={event => {
                setQuery(event.target.value);
                setFilteredPage(1);
              }} />
          </label>
          {query && <button type="button" className="pager-btn" onClick={() => {
            setQuery("");
            input.current?.focus();
          }}>Clear</button>}
          <span className="pager-info" role="status">{total} of {rows.length} records</span>
        </div>
      )}
      <div className="table-scroll">
        <table>
          <thead>{head}</thead>
          <tbody>{total ? shown.map(renderRow) : filtering && search ? (
            <tr><td colSpan={search.columns} className="muted">No matches. Try fewer words or clear the search.</td></tr>
          ) : empty}</tbody>
        </table>
      </div>
      {pages > 1 && (
        <nav className="pager" aria-label="Pagination">
          <button type="button" className="pager-btn" onClick={() => navigate(current - 1)} disabled={current === 1}>‹ Prev</button>
          {numbers.map((p, i) => {
            const gap = i > 0 && p - numbers[i - 1]! > 1;
            return (
              <span key={p} style={{ display: "inline-flex", alignItems: "center" }}>
                {gap && <span className="pager-gap">…</span>}
                <button type="button" aria-label={`Page ${p}`} aria-current={p === current ? "page" : undefined} className={`pager-btn${p === current ? " active" : ""}`} onClick={() => navigate(p)}>{p}</button>
              </span>
            );
          })}
          <button type="button" className="pager-btn" onClick={() => navigate(current + 1)} disabled={current === pages}>Next ›</button>
          <span className="pager-info" aria-live="polite">{start + 1}–{start + shown.length} of {total} · newest first</span>
        </nav>
      )}
    </>
  );
}
