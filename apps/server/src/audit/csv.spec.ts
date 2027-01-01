import { describe, expect, it } from 'vitest';
import { csvLine } from './csv.js';

/** A line with that cell alone, without its end. */
const cell = (value: string | null | undefined): string => csvLine([value]).slice(0, -2);

describe('a line of a CSV', () => {
  it('has its cells as they are, and ends as RFC 4180 says', () => {
    expect(csvLine(['1', 'Ada Lovelace', "O'Hara", 'Facturación, año'])).toBe(
      `1,Ada Lovelace,O'Hara,"Facturación, año"\r\n`,
    );
  });

  it.each([
    ['a comma', 'a,b', '"a,b"'],
    ['a quote', 'a "b" c', '"a ""b"" c"'],
    ['a line feed', 'a\nb', '"a\nb"'],
    ['the end of a line', 'a\r\nb', '"a\r\nb"'],
    ['a carriage return', 'a\rb', '"a\rb"'],
    ['accents', 'ñ', 'ñ'],
    ['nothing', '', ''],
  ])('keeps %s in its cell', (_, value, expected) => {
    expect(cell(value)).toBe(expected);
  });

  it('is empty where there is nothing', () => {
    expect(csvLine([null, 'a', undefined])).toBe(',a,\r\n');
  });

  it.each([
    ['=1+1', "'=1+1"],
    ['+1', "'+1"],
    ['-1', "'-1"],
    ['@SUM(A1)', "'@SUM(A1)"],
    ['\t=1', "'\t=1"],
    ['\r=1', `"'\r=1"`],
    ['=HYPERLINK("https://evil.example","a")', `"'=HYPERLINK(""https://evil.example"",""a"")"`],
    ['=', "'="],
  ])('has no cell that a spreadsheet would run: %j', (value, expected) => {
    expect(cell(value)).toBe(expected);
  });

  it.each(['a=1', ' =1', '1-2', '{"a":"=1"}', '::1'])('leaves the others alone: %j', value => {
    expect(cell(value).replaceAll('""', '"')).toContain(value);
    expect(cell(value)).not.toContain("'");
  });
});
