/** Keep server order, including duplicate values. All search terms must match. */
export function tablePage<T>(rows: T[], size: number, page: number, query: string, labels?: string[]) {
  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const matches = labels && terms.length ? rows.filter((_, index) => {
    const label = labels[index]?.toLowerCase() ?? "";
    return terms.every(term => label.includes(term));
  }) : rows;
  const total = matches.length;
  const pageSize = Number.isSafeInteger(size) && size > 0 ? size : 12;
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const current = Math.max(1, Math.min(page, pages));
  const start = (current - 1) * pageSize;
  const numbers = [...new Set([1, current - 1, current, current + 1, pages])]
    .filter(n => n > 0 && n <= pages);
  return { total, pages, current, start, numbers, shown: matches.slice(start, start + pageSize) };
}
