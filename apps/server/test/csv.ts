/** The rows of a CSV as in RFC 4180, by the names of its first line. Throws when it is not one. */
export function parseCsv(text: string): Record<string, string>[] {
  const lines: string[][] = [];
  let line: string[] = [];
  let at = 0;
  for (const match of text.matchAll(/(?:"((?:[^"]|"")*)"|([^",\r\n]*))(,|\r\n)/g)) {
    if (match.index !== at) break;
    at += match[0].length;
    line.push(match[1]?.replaceAll('""', '"') ?? match[2]!);
    if (match[3] === ',') continue;
    lines.push(line);
    line = [];
  }
  const [names = [], ...rows] = lines;
  if (at !== text.length || line.length > 0 || rows.some(row => row.length !== names.length)) {
    throw new Error(`not a CSV, from character ${at} on`);
  }
  return rows.map(row => Object.fromEntries(row.map((cell, i) => [names[i]!, cell])));
}
