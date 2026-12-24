export const MARK = "[redacted]";
/** A place in a text to hide. mark is what to print there when it is not MARK, vendor says showSecrets would show it. */
export interface Hit {
  readonly start: number;
  readonly end: number;
  readonly mark?: string | undefined;
  readonly vendor?: boolean | undefined;
}
export type Rule = (text: string) => Hit[];

/** What each rule last found, so scans that see the same text share the work. */
export type Memo = Map<Rule, { readonly text: string; readonly hits: Hit[] }>;

/** Orders the places and joins those that overlap. A joined place keeps the mark of a hit that covers all of it. */
export function mergeHits(hits: readonly Hit[]): readonly Hit[] {
  if (hits.every((hit, index) => !index || hits[index - 1]!.end <= hit.start))
    return hits;
  const merged: Hit[] = [];
  for (const hit of [...hits].sort(
    (a, b) => a.start - b.start || b.end - a.end,
  )) {
    const last = merged.at(-1);
    if (!last || hit.start >= last.end) {
      merged.push(hit);
      continue;
    }
    const covered = hit.end <= last.end;
    const same = hit.start === last.start && hit.end === last.end;
    const mark = covered
      ? (last.mark ?? (same ? hit.mark : undefined))
      : undefined;
    const vendor = last.vendor || hit.vendor;
    if (covered && mark === last.mark && vendor === last.vendor) continue;
    const end = covered ? last.end : hit.end;
    merged[merged.length - 1] = { start: last.start, end, mark, vendor };
  }
  return merged;
}

// A place that cuts a marker the text already holds covers all of that marker, so a second pass changes nothing.
function wholeMarkers(text: string, hits: readonly Hit[]): readonly Hit[] {
  if (!text.includes(MARK)) return hits;
  const reach = MARK.length - 1;
  // The start of the marker that lies across this position.
  const across = (at: number): number | undefined => {
    const first = Math.max(0, at - reach);
    const found = text.slice(first, at + reach).indexOf(MARK);
    return found === -1 ? undefined : first + found;
  };
  return hits.map((hit) => {
    const start = across(hit.start);
    const end = across(hit.end);
    return start === undefined && end === undefined
      ? hit
      : {
          start: start ?? hit.start,
          end: end === undefined ? hit.end : end + MARK.length,
          vendor: hit.vendor,
        };
  });
}

/** Replaces every place once. each sees the places that were hidden. */
export function replaceHits(
  text: string,
  hits: readonly Hit[],
  each?: (hit: Hit) => void,
): string {
  if (!hits.length) return text;
  const parts: string[] = [];
  let cursor = 0;
  for (const hit of mergeHits(wholeMarkers(text, mergeHits(hits)))) {
    each?.(hit);
    parts.push(text.slice(cursor, hit.start), hit.mark ?? MARK);
    cursor = hit.end;
  }
  parts.push(text.slice(cursor));
  return parts.join("");
}

/**
 * Runs rules over one text and lists every place they hide in the original.
 * chained: each rule sees the markers the earlier ones left, as the released versions did.
 * Otherwise every rule sees the original.
 */
export class Trace {
  readonly hits: Hit[] = [];
  text: string;
  // The parts of the text that stand for a hidden place of the original.
  private pieces: { at: number; end: number; from: number; to: number }[] = [];
  constructor(
    original: string,
    private readonly chained: boolean,
    private readonly memo: Memo,
  ) {
    this.text = original;
  }
  run(rules: readonly Rule[]): this {
    for (const rule of rules) {
      let known = this.memo.get(rule);
      if (known?.text !== this.text) {
        known = { text: this.text, hits: rule(this.text) };
        this.memo.set(rule, known);
      }
      this.apply(known.hits);
    }
    return this;
  }
  apply(found: readonly Hit[]): void {
    if (!found.length) return;
    if (!this.chained) {
      for (const hit of found) this.hits.push(hit);
      return;
    }
    const parts: string[] = [];
    const next: typeof this.pieces = [];
    const { pieces, text } = this;
    let cursor = 0;
    let length = 0;
    let index = 0;
    // What to add to a position outside every piece to find it in the original.
    let shift = 0;
    const keep = (to: number): void => {
      while (index < pieces.length && pieces[index]!.at < to) {
        const piece = pieces[index]!;
        const at = Math.max(piece.at, cursor);
        const end = Math.min(piece.end, to);
        if (end > at)
          next.push({
            ...piece,
            at: length + at - cursor,
            end: length + end - cursor,
          });
        if (piece.end > to) break;
        shift = piece.to - piece.end;
        index++;
      }
      parts.push(text.slice(cursor, to));
      length += to - cursor;
      cursor = to;
    };
    for (const { start, end, mark = MARK, vendor } of mergeHits(found)) {
      keep(start);
      let from = start + shift;
      if (index < pieces.length && pieces[index]!.at <= start)
        from = pieces[index]!.from;
      let to: number | undefined;
      while (index < pieces.length && pieces[index]!.at < end) {
        const piece = pieces[index]!;
        to = piece.to;
        if (piece.end > end) break;
        to = undefined;
        shift = piece.to - piece.end;
        index++;
      }
      to ??= end + shift;
      this.hits.push({ start: from, end: to, mark, vendor });
      next.push({ at: length, end: length + mark.length, from, to });
      parts.push(mark);
      length += mark.length;
      cursor = end;
    }
    keep(text.length);
    this.text = parts.join("");
    this.pieces = next;
  }
}
/** Finds the places of a decoded JSON string in its literal, which starts at offset. */
export function inLiteral(
  literal: string,
  offset: number,
  hits: readonly Hit[],
): Hit[] {
  if (!hits.length) return [];
  const at: number[] = [];
  let position = 1;
  while (position < literal.length - 1) {
    at.push(offset + position);
    position +=
      literal[position] !== "\\" ? 1 : literal[position + 1] === "u" ? 6 : 2;
  }
  at.push(offset + position);
  return hits.map(({ start, end, mark, vendor }) => ({
    start: at[start]!,
    end: at[end]!,
    mark: mark === undefined ? undefined : JSON.stringify(mark).slice(1, -1),
    vendor,
  }));
}

function lineEnd(value: string, from: number): number {
  lineBreak.lastIndex = from;
  return lineBreak.exec(value)?.index ?? value.length;
}
const lineBreak = /[\r\n]/g;

/** Hides a header that is folded over lines. One pass: a header that is not folded skips the rest of its line. */
export const foldedAuthorization =
  (dashes: boolean): Rule =>
  (value) => {
    const pattern = new RegExp(
      `(?<![\\w.#-])${dashes ? "-{0,2}" : ""}authorization["']?[ \\t]*[:=][ \\t]*`,
      "gi",
    );
    const hits: Hit[] = [];
    while (pattern.exec(value)) {
      const start = pattern.lastIndex;
      const first = lineEnd(value, start);
      let end = first;
      for (;;) {
        const next =
          value[end] === "\n"
            ? end + 1
            : value[end] === "\r" && value[end + 1] === "\n"
              ? end + 2
              : -1;
        if (next === -1 || (value[next] !== " " && value[next] !== "\t")) break;
        end = lineEnd(value, next);
      }
      if (end !== first) hits.push({ start, end });
      pattern.lastIndex = end;
    }
    return hits;
  };

/** Hides what a pattern matches after its head, the text of the first groups that matched. */
export const afterHead =
  (pattern: RegExp, vendor?: (name: string) => boolean): Rule =>
  (text) => {
    const hits: Hit[] = [];
    for (const match of text.matchAll(pattern)) {
      const name = match[1] ?? match[3]!;
      const head = name.length + (match[2] ?? match[4] ?? "").length;
      hits.push({
        start: match.index + head,
        end: match.index + match[0].length,
        ...(vendor?.(name) ? { vendor: true } : {}),
      });
    }
    return hits;
  };

export const parametersAuthorization = (dashes: boolean): Rule =>
  afterHead(
    new RegExp(
      `(?<![\\w.#-])(${dashes ? "-{0,2}" : ""}authorization)(["']?[ \\t]*[:=][ \\t]*)(?:[a-z][a-z0-9+.-]*[ \\t]+)?[\\w-]+[ \\t]*=[^\\r\\n]*`,
      "gi",
    ),
  );

/** One value after a secret name: the head groups, then whatever value matches. */
export const assignmentPattern = (
  keys: Iterable<string>,
  value: string,
): RegExp =>
  new RegExp(
    `(?<![\\w.#-])(?:(authorization)(["']?[ \\t]*[:=][ \\t]*)(?:[a-z][a-z0-9+.-]*[ \\t]+)?|(${alternatives(keys)})(["']?[ \\t]*[:=][ \\t]*)(?:bearer[ \\t]+)?)(?:${value})`,
    "gi",
  );
const alternatives = (keys: Iterable<string>): string =>
  [...keys]
    .filter((key) => key !== "authorization")
    .map((key) => key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
    .join("|");

/**
 * Reads values with all of their rest, as in password="[redacted]"rest, and returns where one ends, or its start
 * when there is none. A quote that is never closed ends the value. Every quote inside the text such a search went
 * through is unclosed too, so no text is searched twice.
 */
export function valueReader(text: string): (from: number) => number {
  const unclosed: Record<string, number> = { '"': -1, "'": -1 };
  const closing = (from: number, quote: string): number => {
    if (from < unclosed[quote]!) return -1;
    let at = from + 1;
    for (; at < text.length; at++) {
      const character = text[at]!;
      if (character === quote) return at + 1;
      if (character === "\\" && !/./.test(text[++at] ?? "")) break;
    }
    unclosed[quote] = at;
    return -1;
  };
  const plain = /[^\s,;&\]})"'[]+/y;
  return (from) => {
    let at = from;
    while (at < text.length) {
      const character = text[at]!;
      if (character === '"' || character === "'") {
        const end = closing(at, character);
        if (end === -1) break;
        at = end;
      } else if (character === "[")
        at += text.startsWith(MARK, at) ? MARK.length : 1;
      else {
        plain.lastIndex = at;
        if (!plain.test(text)) break;
        at = plain.lastIndex;
      }
    }
    return at;
  };
}
/** The end of the value after an optional scheme word such as Bearer, or from when there is no value. */
export function schemeValueEnd(
  text: string,
  read: (from: number) => number,
  from: number,
  scheme: RegExp,
): { value: number; end: number } {
  scheme.lastIndex = from;
  const value = scheme.test(text) ? scheme.lastIndex : from;
  const end = read(value);
  return end === value && value !== from
    ? { value: from, end: read(from) }
    : { value, end };
}
export const bearer = /bearer[ \t]+/iy;
const anyScheme = /[a-z][a-z0-9+.-]*[ \t]+/iy;

/** Hides a value with all of its rest after a secret name. The name may be a switch, --authorization=Basic ... */
export const wholeAssignments = (
  keys: Iterable<string>,
  vendor?: (name: string) => boolean,
): Rule => {
  const head = `(?<![\\w.#-])(?:-{0,2}(authorization)|(${alternatives(keys)}))["']?[ \\t]*[:=][ \\t]*`;
  return (text) => {
    const pattern = new RegExp(head, "gi");
    const read = valueReader(text);
    const hits: Hit[] = [];
    for (let match; (match = pattern.exec(text)); ) {
      const start = pattern.lastIndex;
      const scheme = match[1] ? anyScheme : bearer;
      const { value, end } = schemeValueEnd(text, read, start, scheme);
      if (end === value) continue;
      hits.push({ start, end, vendor: vendor?.(match[2] ?? "") });
      pattern.lastIndex = end;
    }
    return hits;
  };
};

// The text rules of release 1.4.0. A hosted run must hide at least what they hid, so they never change.
const releasedKeys = [
  "access_token",
  "client_id",
  "client_secret",
  "member_cid",
  "token",
  "authorization",
  "cid",
  "customer_id",
  "#repo.cid",
  "children_cids",
  "clientsecret",
  "clientid",
  "membercid",
  "refresh_token",
  "privatekey",
  "password",
  "passwd",
  "passphrase",
  "secret",
  "api_key",
  "apikey",
  "private_key",
  "secret_key",
  "access_key",
  "sig",
  "accountkey",
];
export const releasedAssignments = (
  vendor: (name: string) => boolean,
): readonly Rule[] => [
  foldedAuthorization(false),
  parametersAuthorization(false),
  afterHead(
    assignmentPattern(
      releasedKeys,
      `\\[redacted\\]|"(?:\\\\.|[^"\\\\])*"|'(?:\\\\.|[^'\\\\])*'|[^\\s,;&\\]})"']+`,
    ),
    vendor,
  ),
];
// Release 1.4.0 looked for key blocks and JWTs in one pattern. This finds the same places in linear time:
// a run that is no JWT is skipped whole, except for the start of a key block at its end.
export const releasedTokens: Rule = (text) => {
  const pattern =
    /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)|\beyJ[\w-]+(\.[\w-]+\.[\w-]+)?/gi;
  const hits: Hit[] = [];
  for (let match; (match = pattern.exec(text)); ) {
    if (match[0].startsWith("-") || match[1] !== undefined)
      hits.push({ start: match.index, end: pattern.lastIndex });
    else if (/-----BEGIN$/i.test(match[0].slice(-10))) pattern.lastIndex -= 10;
  }
  return hits;
};
/** Release 1.4.0 replaced its forms one after another, longest first. */
export const releasedForms = (forms: Iterable<string>): Rule[] =>
  [...forms]
    .sort((a, b) => b.length - a.length)
    .map((form) => (text) => {
      const hits: Hit[] = [];
      for (
        let at = text.indexOf(form);
        at !== -1;
        at = text.indexOf(form, at + form.length)
      )
        hits.push({ start: at, end: at + form.length });
      return hits;
    });
