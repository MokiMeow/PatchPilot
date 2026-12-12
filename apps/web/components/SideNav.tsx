"use client";

import { useEffect, useRef, useState } from "react";
import { usePathname } from "next/navigation";
import { matchingPages } from "./page-finder";
import { Menu, X, Search, CornerDownLeft, Activity, Bell, Boxes, CheckSquare, Eye, Gauge, GitPullRequest, Radar, ReceiptText, ScanLine, Settings, Shield, SquareStack } from "lucide-react";

const NAV = [
  ["/dashboard", "Watch Commander", Gauge],
  ["/threat-radar", "Threat Radar", Radar],
  ["/scanners", "Scanner Coverage", ScanLine],
  ["/watch", "Watch Mode", Eye],
  ["/providers", "Providers", Boxes],
  ["/blast-radius", "Blast Radius", SquareStack],
  ["/projects", "Projects", Shield],
  ["/findings", "Findings", Activity],
  ["/remediations", "Remediation Jobs", GitPullRequest],
  ["/approvals", "Approvals", Bell],
  ["/approval-queue", "Approval Queue", CheckSquare],
  ["/audit", "Audit Receipts", ReceiptText],
  ["/settings", "Settings", Settings]
] as const;

export function SideNav() {
  const pathname = usePathname();
  const [expanded, setExpanded] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  return (
    <>
      <PageFinder pathname={pathname} />
      <button type="button" className="nav-toggle" ref={trigger}
        aria-expanded={expanded} aria-controls="workspace-nav"
        onKeyDown={event => {
          if (event.key === "Escape") setExpanded(false);
        }}
        onClick={() => setExpanded(!expanded)}>
        {expanded ? <X size={17} aria-hidden /> : <Menu size={17} aria-hidden />}
        {expanded ? "Close" : "Menu"}
      </button>
      <nav id="workspace-nav" aria-label="Workspace" className="nav"
        onKeyDown={event => {
          if (event.key === "Escape" && expanded && trigger.current?.getClientRects().length) {
            setExpanded(false);
            trigger.current.focus();
          }
        }}>
        {NAV.map(([href, label, Icon]) => {
          const active = pathname === href || pathname.startsWith(`${href}/`);
          return (
            <a key={href} href={href} className={active ? "active" : undefined} aria-current={active ? "page" : undefined}>
              <Icon size={16} />
              {label}
            </a>
          );
        })}
      </nav>
    </>
  );
}

function PageFinder({ pathname }: { pathname: string }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const selected = useRef<HTMLLIElement>(null);
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);
  const pages = matchingPages(NAV, query);
  const current = pages[cursor];

  function open() {
    setQuery("");
    setCursor(0);
    dialog.current?.showModal();
    dialog.current?.querySelector("ul")?.scrollTo(0, 0);
    input.current?.focus();
  }

  useEffect(() => {
    function shortcut(event: KeyboardEvent) {
      if (event.defaultPrevented || event.isComposing || event.altKey || event.shiftKey ||
          !(event.metaKey || event.ctrlKey) || event.key.toLowerCase() !== "k") return;
      event.preventDefault();
      if (!document.querySelector("dialog[open]")) open();
    }
    window.addEventListener("keydown", shortcut);
    return () => window.removeEventListener("keydown", shortcut);
  }, []);

  useEffect(() => {
    selected.current?.scrollIntoView({ block: "nearest" });
  }, [cursor, query]);

  function visit(href: string) {
    dialog.current?.close();
    if (href === pathname) document.getElementById("workspace-main")?.focus();
    else window.location.assign(href);
  }

  return (
    <>
      <button type="button" className="finder-trigger" onClick={open}
        aria-label="Find a page" aria-haspopup="dialog" aria-keyshortcuts="Control+k Meta+k">
        <Search size={16} aria-hidden />
        <span>Find a page</span><kbd>Ctrl / ⌘ K</kbd>
      </button>
      <dialog ref={dialog} className="finder" aria-label="Find a page"
        onClick={event => {
          if (event.target === dialog.current) dialog.current.close();
        }}>
        <div className="finder-panel">
          <div className="finder-field">
            <Search size={19} aria-hidden />
            <input ref={input} role="combobox" aria-label="Search workspace pages"
              aria-autocomplete="list" aria-controls="finder-pages" aria-expanded="true"
              aria-activedescendant={current ? `page-option-${cursor}` : undefined}
              placeholder="Find a page…" autoComplete="off" spellCheck={false}
              value={query} onChange={event => {
                setQuery(event.target.value);
                setCursor(0);
              }}
              onKeyDown={event => {
                if (event.nativeEvent.isComposing || !current) return;
                if (event.key === "Enter") {
                  event.preventDefault();
                  visit(current[0]);
                } else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
                  event.preventDefault();
                  const delta = event.key === "ArrowDown" ? 1 : -1;
                  setCursor(i => (i + delta + pages.length) % pages.length);
                }
              }} />
            <button type="button" aria-label="Close page finder" onClick={() => dialog.current?.close()}>
              <X size={17} aria-hidden />
            </button>
          </div>
          <ul id="finder-pages" role="listbox" aria-label="Workspace pages">
            {pages.map(([href, label, Icon], i) => (
              <li key={href} id={`page-option-${i}`} role="option" aria-selected={cursor === i}
                ref={cursor === i ? selected : undefined} onClick={() => visit(href)}>
                <Icon size={17} aria-hidden />
                <span>{label}</span>
                {href === pathname && <small>Current</small>}
                {cursor === i && <CornerDownLeft size={15} aria-hidden />}
              </li>
            ))}
          </ul>
          <div className="finder-foot">
            <span role="status">{pages.length === 0 ? "No pages found. Try another word." :
              pages.length === 1 ? "1 page" : `${pages.length} pages`}</span>
            {current && <span aria-hidden="true">↑ ↓ Move　↵ Open　Esc Close</span>}
          </div>
        </div>
      </dialog>
    </>
  );
}
