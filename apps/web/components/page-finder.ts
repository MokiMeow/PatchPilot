/** Rank full labels before word prefixes, then substrings. Ties retain menu order. */
export function matchingPages<T extends readonly [string, string, ...unknown[]]>(
  pages: readonly T[], query: string
): T[] {
  const text = query.trim().toLowerCase().replace(/\s+/g, " ");
  if (!text) return [...pages];
  const words = text.split(" ");
  const hits = [];
  for (const page of pages) {
    const label = page[1].toLowerCase();
    const terms = (label + " " + page[0].slice(1)).split(/[\s-]+/);
    if (!words.every(word => terms.some(term => term.includes(word)))) continue;
    const rank = label === text ? 0 : label.startsWith(text) ? 1 :
      words.every(word => terms.some(term => term.startsWith(word))) ? 2 : 3;
    hits.push({ page, rank });
  }
  return hits.sort((a, b) => a.rank - b.rank).map(hit => hit.page);
}
