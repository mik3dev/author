/** What a spreadsheet would run as a formula, whatever quotes it has around it. */
const FORMULA = /^[=+\-@\t\r]/;
const NEEDS_QUOTES = /[",\r\n]/;

function cellOf(value: string): string {
  const text = FORMULA.test(value) ? `'${value}` : value;
  return NEEDS_QUOTES.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

/** One line of a CSV as in RFC 4180, with its end. Nothing is an empty cell. */
export const csvLine = (cells: readonly (string | null | undefined)[]): string =>
  `${cells.map(value => cellOf(value ?? '')).join(',')}\r\n`;
