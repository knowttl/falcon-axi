import { encode } from "@toon-format/toon";
import { randomUUID } from "node:crypto";
import { normalizeJsonNumber, object, RawNumber } from "./core.js";
import {
  afterHead,
  assignmentPattern,
  bearer,
  foldedAuthorization,
  inLiteral,
  parametersAuthorization,
  releasedAssignments,
  releasedForms,
  releasedTokens,
  replaceHits,
  schemeValueEnd,
  Trace,
  valueReader,
  wholeAssignments,
} from "./hiding.js";
import type { Hit, Memo, Rule } from "./hiding.js";

const secrets = new Set<string>();
// The forms release 1.4.0 looked for.
const releasedSecrets = new Set<string>();
// The URL forms, whose own percent escapes match in any case.
const escapedForms = new Set<string>();
type Form = { text: string; anyCase?: RegExp };
const memberCids = new Set<string>();
// The rules for the registered values, built once after each registration.
let registeredRules: { released: Rule[]; current: Rule[] } | undefined;
export function registerMemberCid(value: string): void {
  if (value) {
    memberCids.add(value);
    registeredRules = undefined;
  }
}
// Shorter values would also match ordinary base64 text.
const MIN_ENCODED_SECRET = 8;
export function registerSecret(value: string): void {
  if (value) {
    const urlForms = [
      encodeURIComponent(value),
      new URLSearchParams({ value }).toString().slice(6),
    ];
    for (const form of urlForms) escapedForms.add(form);
    for (const form of [
      value,
      JSON.stringify(value).slice(1, -1),
      ...urlForms,
    ]) {
      secrets.add(form);
      releasedSecrets.add(form);
    }
    if (value.length >= MIN_ENCODED_SECRET) {
      const bytes = Buffer.from(value);
      const exact = bytes.toString("base64");
      const url = exact.replaceAll("+", "-").replaceAll("/", "_");
      // Padding carries no secret bits, so the unpadded forms also cover padded text.
      for (const form of [exact, url]) secrets.add(form.replace(/=+$/, ""));
      // Each of the three byte alignments leaves a stable core inside longer base64 text.
      for (const offset of [0, 1, 2]) {
        const core = Buffer.concat([Buffer.alloc(offset), bytes])
          .toString("base64")
          .slice(
            Math.ceil((offset * 8) / 6),
            Math.floor(((offset + bytes.length) * 8) / 6),
          );
        secrets.add(core);
        secrets.add(core.replaceAll("+", "-").replaceAll("/", "_"));
      }
    }
    registeredRules = undefined;
  }
}
// Only the hex digits of a URL form's own escapes match in any case, every other character exactly.
const compile = (text: string): Form =>
  escapedForms.has(text) && /%[0-9A-F]?[A-F]/.test(text)
    ? {
        text,
        anyCase: new RegExp(
          text
            .replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
            .replace(
              /%([0-9A-F])([0-9A-F])/g,
              (_escape, high: string, low: string) =>
                `%${[high, low].map((digit) => (/[A-F]/.test(digit) ? `[${digit}${digit.toLowerCase()}]` : digit)).join("")}`,
            ),
          "g",
        ),
      }
    : { text };
// Every match of every form, also where one secret starts or contains another.
const formRule =
  (forms: readonly Form[]): Rule =>
  (value) => {
    const hits: Hit[] = [];
    for (const form of forms) {
      if (form.anyCase) {
        const pattern = form.anyCase;
        pattern.lastIndex = 0;
        for (let match; (match = pattern.exec(value)); ) {
          hits.push({ start: match.index, end: pattern.lastIndex });
          pattern.lastIndex = match.index + 1;
        }
      } else
        for (
          let at = value.indexOf(form.text);
          at !== -1;
          at = value.indexOf(form.text, at + 1)
        )
          hits.push({ start: at, end: at + form.text.length });
    }
    return hits;
  };
// A CID inside a composite detection id stays, because that id is the input to detection show.
const memberCidRule =
  (cid: string): Rule =>
  (value) => {
    const hits: Hit[] = [];
    for (
      let at = value.indexOf(cid);
      at !== -1;
      at = value.indexOf(cid, at + cid.length)
    ) {
      const end = at + cid.length;
      if (
        !/^:(?:ind|automated-lead):[^\s"'`,]/.test(value.slice(end, end + 17))
      )
        hits.push({ start: at, end });
    }
    return hits;
  };
const ownRules = (): NonNullable<typeof registeredRules> => {
  if (!registeredRules) {
    const cids = [...memberCids].map(memberCidRule);
    registeredRules = {
      released: [...releasedForms(releasedSecrets), ...cids],
      current: [formRule([...secrets].map(compile)), ...cids],
    };
  }
  return registeredRules;
};
// Every place the released rules, the current rules in turn or one current rule alone find in the original text.
function search(
  value: string,
  current: readonly Rule[],
  released: readonly Rule[],
): Hit[] {
  const memo: Memo = new Map();
  return [
    ...new Trace(value, true, memo).run(current).hits,
    ...new Trace(value, false, memo).run(current).hits,
    ...new Trace(value, true, memo).run(released).hits,
  ];
}
export function redactText(value: string): string {
  const { released, current } = ownRules();
  return replaceHits(value, search(value, current, released));
}
function redactNumber(value: string): string {
  const number = normalizeJsonNumber(value);
  if (
    number !== undefined &&
    [...secrets, ...memberCids].some(
      (secret) => normalizeJsonNumber(secret) === number,
    )
  )
    return "[redacted]";
  return value;
}
const secretKeys = new Set([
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
]);
// Field names Falcon itself can return as a vendor secret. showSecrets never covers the tool's own credential fields.
const vendorSecretKeys = new Set([
  "password",
  "passwd",
  "passphrase",
  "secret",
  "api_key",
  "apikey",
  "private_key",
  "privatekey",
  "secret_key",
  "access_key",
  "accountkey",
  "sig",
]);
export const SECRETS_HIDDEN =
  "Falcon returned secret values that are replaced by [redacted]. Set showSecrets: true in the file profile, or FALCON_AXI_SHOW_SECRETS=true for an environment profile, to show them";
let vendorSecrets:
  | { show: boolean; hidden: boolean; notice: boolean; values: boolean }
  | undefined;
/** Renders vendor-returned secret fields by the profile's showSecrets inside fn; everything else stays strict. */
type SecretSwitch = { showSecrets?: boolean; secretsNotice?: boolean };
const switchState = (credential: SecretSwitch, values = false) => ({
  show: credential.showSecrets === true,
  hidden: false,
  notice: credential.secretsNotice !== false,
  values,
});
export async function revealing<T>(
  credential: SecretSwitch,
  fn: () => Promise<T>,
): Promise<T> {
  const saved = vendorSecrets;
  vendorSecrets = switchState(credential);
  try {
    return await fn();
  } finally {
    vendorSecrets = saved;
  }
}
/** secretValues hides every value field, for a route that returns a secret as its value. */
export function revealingNow<T>(
  credential: SecretSwitch,
  fn: () => T,
  secretValues = false,
): T {
  const saved = vendorSecrets;
  vendorSecrets = switchState(credential, secretValues);
  try {
    return fn();
  } finally {
    vendorSecrets = saved;
  }
}
// The installation token API returns each token in a plain value field.
export const returnsSecretValues = (path: string): boolean =>
  /^\/installation-tokens\/entities\/tokens\/v1\/?$/i.test(path.split("?")[0]!);
const hostedRun = (): boolean =>
  /^(?:true|1)$/i.test(process.env.FALCON_AXI_HOSTED ?? "");
// A hosted run without a showSecrets setting prints as release 1.4.0 did, or hides more.
const hostedLegacy = (): boolean =>
  vendorSecrets ? !vendorSecrets.notice : hostedRun();
const SECRET_NAME =
  /(?:token|secret|password|passwd|passphrase|apikey|accesskey|secretkey|privatekey|accountkey|connectionstring)$/;
const DESCRIBING_WORDS = new Set([
  "is",
  "has",
  "requires",
  "require",
  "needs",
  "need",
  "enable",
  "enabled",
  "allow",
  "allows",
  "use",
  "uses",
  "show",
  "num",
  "max",
  "min",
]);
// These name a page cursor, but only right before the word token: prev_password and prev_access_token hold secrets.
const CURSOR_WORDS = new Set([
  "last",
  "next",
  "page",
  "pagination",
  "continuation",
  "cursor",
  "prev",
  "previous",
  "resume",
  "scroll",
  "sync",
  "after",
  "before",
  "offset",
  "marker",
]);
// A value such as expired or missing says what state a secret is in and holds none.
const STATUS_VALUE =
  /^(?:expired|invalid|missing|revoked|required|none|null|true|false|undefined|unknown|unset|empty|n\/a)$/i;
// Names such as uninstall_token, x-api-key or AWS_SECRET_ACCESS_KEY, but not next_token, resp.next_token,
// auth.has_password or token_count. The first word and the word right before the secret word decide.
export const namesVendorSecret = (name: string): boolean => {
  if (!/(?:token|secret|passwd|word|phrase|key|string)$/i.test(name))
    return false;
  const words = name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  const match = SECRET_NAME.exec(words.join(""));
  if (!match) return false;
  if (DESCRIBING_WORDS.has(words[0]!)) return false;
  let index = 0;
  let offset = 0;
  while (offset + words[index]!.length <= match.index)
    offset += words[index++]!.length;
  const before =
    match.index > offset
      ? words[index]!.slice(0, match.index - offset)
      : words[index - 1];
  return (
    before === undefined ||
    !(
      DESCRIBING_WORDS.has(before) ||
      (match[0] === "token" && CURSOR_WORDS.has(before))
    )
  );
};
type Hide = false | "own" | "vendor";
const keyKind = (name: string): Hide => {
  const key = name.toLowerCase();
  const vendor =
    vendorSecretKeys.has(key) ||
    (!secretKeys.has(key) &&
      !hostedLegacy() &&
      (namesVendorSecret(name) ||
        (vendorSecrets?.values === true && key === "value")));
  if (vendor) return vendorSecrets?.show ? false : "vendor";
  return secretKeys.has(key) ? "own" : false;
};
const hidesKey = (name: string): boolean => keyKind(name) !== false;
const hidesVendorKey = (name: string): boolean => keyKind(name) === "vendor";
// Nothing was hidden for null, blank text, text that is already a placeholder or the tool's own
// credential, which showSecrets never shows.
const realValue = (value: unknown): boolean =>
  value instanceof RawNumber ||
  (typeof value === "string"
    ? redactText(value.replace(/^(["'])(.*)\1$/s, "$2"))
        .replaceAll("[redacted]", "")
        .trim() !== ""
    : Array.isArray(value)
      ? value.some(realValue)
      : object(value)
        ? Object.values(value).some(realValue)
        : value !== null && value !== undefined);
// A boolean or null holds no secret, but a hosted run that does not show secrets hides them as release 1.4.0 did,
// also when the profile sets showSecrets to false.
const neverSecret = (value: unknown): boolean =>
  (typeof value === "boolean" || value === null) &&
  !hostedLegacy() &&
  (vendorSecrets?.show === true || !hostedRun());
const hid = (kind: Hide, value: unknown): void => {
  if (kind === "vendor" && vendorSecrets && realValue(value))
    vendorSecrets.hidden = true;
};
const pairNameFields = ["key", "name", "field", "property", "attribute"];
const pairValueFields = ["value", "data", "values", "val", "string_value"];
export const isPairName = (name: string): boolean =>
  pairNameFields.includes(name.toLowerCase());
export const isPairValue = (name: string): boolean =>
  pairValueFields.includes(name.toLowerCase());
export const isSecretKey = (name: string): boolean =>
  secretKeys.has(name.toLowerCase());
const isVendorKey = (name: string): boolean =>
  vendorSecretKeys.has(name.toLowerCase());
const wholeAssignment = wholeAssignments(secretKeys, isVendorKey);
const ownAssignment = wholeAssignments(
  [...secretKeys].filter((key) => !vendorSecretKeys.has(key)),
);
const hostedAssignment = afterHead(
  assignmentPattern(
    secretKeys,
    String.raw`"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(?:\[redacted\]|[^\s,;&\]})"'])+`,
  ),
  isVendorKey,
);
// A name may follow - or --, as in --password=... or --api-key=...
const namedValue =
  /(?<![\w.#-])(--?)?([A-Za-z][\w.-]*)(["']?[ \t]*[:=][ \t]*)/g;
// PowerShell -Password value and -Token value, one value after the switch.
const switchValue =
  /(?<![\w.#-])(-(?:password|token)[ \t]+)("(?:`.|[^"`])*"|'(?:''|[^'])*'|[^\s"'`;|-][^\s"'`;|]*)/gi;
// name=value and name: value text whose name says it holds a secret, such as DB_PASSWORD=... or x-api-key: ...
const namedValues: Rule = (value) => {
  const hits: Hit[] = [];
  const read = valueReader(value);
  namedValue.lastIndex = 0;
  for (let match; (match = namedValue.exec(value)); ) {
    const name = match[2]!;
    // Without a dash, the assignment rule already hides the tool's own names.
    const kind = keyKind(name);
    if (!kind || (secretKeys.has(name.toLowerCase()) && !match[1])) continue;
    const start = namedValue.lastIndex;
    const { value: from, end } = schemeValueEnd(value, read, start, bearer);
    if (
      end === from ||
      (kind === "vendor" && STATUS_VALUE.test(value.slice(from, end)))
    )
      continue;
    hits.push({ start, end, vendor: kind === "vendor" });
    namedValue.lastIndex = end;
  }
  return hits;
};
const switchValues: Rule = (value) => {
  const hits: Hit[] = [];
  for (const match of value.matchAll(switchValue)) {
    const kind = keyKind(match[1]!.slice(1).trim());
    if (!kind || (kind === "vendor" && STATUS_VALUE.test(match[2]!))) continue;
    hits.push({
      start: match.index + match[1]!.length,
      end: match.index + match[0].length,
      vendor: kind === "vendor",
    });
  }
  return hits;
};
// An IPv6 host in brackets, with or without a port, is not a user name.
const urlPassword =
  /(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*:\/\/(?!\[[\da-f.]*:[\da-f:.]*(?:%[\w.-]+)?\](?::\d{1,5})?(?:$|[\s\/?#"',;)\]}<>]))[^\s:@\/?#]*:/gi;
const authorityRest = /[^\s\/?#]*/y;
const port = /^\d{1,5}["',;)\]}<>]/;
const hostThenText = /^(?:[\w.-]+|\[[\da-f:.]+\])(?::\d{1,5})?["',;)\]}<>]/i;
// The backslashes right before a quote say how deep in nested JSON text it stands: none or an escaped
// backslash is depth 1, \" is depth 2, \\\" is depth 4. A string ends at its own quote of the same depth.
function quoteDepth(value: string, quote: number): number {
  let start = quote;
  while (value[start - 1] === "\\") start--;
  const slashes = quote - start + 1;
  return slashes & -slashes;
}
// Hides the password in https://user:password@host. A URL in quotes ends at its closing quote. A password may
// hold a raw @, so the last one counts, but not one after a complete host and a quote, comma or bracket, as in
// "https://user:password@host,alice@example.com". A number before such a sign is a port.
const urlPasswords: Rule = (value) => {
  const hits: Hit[] = [];
  urlPassword.lastIndex = 0;
  for (let match; (match = urlPassword.exec(value)); ) {
    const start = urlPassword.lastIndex;
    authorityRest.lastIndex = start;
    let rest = authorityRest.exec(value)![0];
    const open = match.index - 1;
    const quote = value[open];
    if (quote === '"' || quote === "'") {
      const depth = quoteDepth(value, open);
      let end = rest.indexOf(quote);
      while (end !== -1 && quoteDepth(rest, end) !== depth)
        end = rest.indexOf(quote, end + 1);
      if (end !== -1) rest = rest.slice(0, end);
    }
    let at = rest.indexOf("@");
    if (at === -1 || port.test(rest)) continue;
    for (let next; (next = rest.indexOf("@", at + 1)) !== -1; at = next)
      if (hostThenText.test(rest.slice(at + 1, next))) break;
    if (at === 0) continue;
    urlPassword.lastIndex = start + at;
    hits.push({ start, end: start + at, vendor: true });
  }
  return hits;
};
const keyBlocks: Rule = (value) =>
  [
    ...value.matchAll(
      /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/gi,
    ),
  ].map(({ 0: block, index }) => ({ start: index, end: index + block.length }));
// A candidate consumes its whole run first, so no start position is rescanned.
const jwts: Rule = (value) =>
  [...value.matchAll(/\beyJ[\w-]+(\.[\w-]+\.[\w-]+)?/gi)]
    .filter((match) => match[1] !== undefined)
    .map(({ 0: run, index }) => ({ start: index, end: index + run.length }));
const TOKENS: readonly Rule[] = [keyBlocks, jwts];
const RELEASED_ASSIGNMENTS = releasedAssignments(isVendorKey);
const HOSTED_ASSIGNMENTS: readonly Rule[] = [
  ...RELEASED_ASSIGNMENTS.slice(0, 2),
  hostedAssignment,
];
const headers: readonly Rule[] = [
  foldedAuthorization(true),
  parametersAuthorization(true),
];
const SHOWN_ASSIGNMENTS: readonly Rule[] = [
  ...headers,
  ownAssignment,
  namedValues,
  switchValues,
];
const ALL_ASSIGNMENTS: readonly Rule[] = [
  ...headers,
  wholeAssignment,
  namedValues,
  switchValues,
  urlPasswords,
];
// Release 1.4.0 ran its rules more than once on some output, such as a preview that is printed later, and a later
// pass could find what the markers of an earlier one uncovered. No output had more passes than this.
const PASSES = 4;
/** early rules search the whole text, late rules the text between lines of JSON. chained is explained at Trace. */
interface Scan {
  readonly early: readonly Rule[];
  readonly late: readonly Rule[];
  readonly chained: boolean;
  /** How often the rules run over their own output at most, once by default. */
  readonly passes?: number;
}
// The rules of release 1.4.0, the current rules in turn, and each current rule alone all search the original text,
// and every place any of them finds is hidden. So no rule can take away a name, a boundary or a part of a secret
// that another rule needs. With showSecrets, only the current rules for the tool's own credential remain.
const scans = (): Scan[] => {
  const own = ownRules();
  const early = [...own.current, ...TOKENS];
  const late = hostedLegacy()
    ? HOSTED_ASSIGNMENTS
    : vendorSecrets?.show
      ? SHOWN_ASSIGNMENTS
      : ALL_ASSIGNMENTS;
  return [
    { early, late, chained: true },
    { early, late, chained: false },
    ...(vendorSecrets?.show
      ? []
      : [
          {
            early: [...own.released, releasedTokens],
            late: RELEASED_ASSIGNMENTS,
            chained: true,
            passes: PASSES,
          },
        ]),
  ];
};
// Replaces the places and remembers whether showSecrets would have shown one of them.
function hide(value: string, hits: readonly Hit[]): string {
  return replaceHits(value, hits, ({ start, end, vendor }) => {
    if (
      vendor &&
      vendorSecrets?.hidden === false &&
      realValue(
        redactTokens(value.slice(start, end).replace(/^bearer[ \t]+/i, "")),
      )
    )
      vendorSecrets.hidden = true;
  });
}
// Every rule but those for the registered values needs one of these somewhere in the text.
const RULE_SIGNS = /[:=[{]|eyJ|-----BEGIN|-(?:password|token)[ \t]/i;
const nothingToHide = (value: string): boolean => {
  if (RULE_SIGNS.test(value)) return false;
  const { current, released } = ownRules();
  return [...current, ...released].every((rule) => !rule(value).length);
};
export function redactAssignments(value: string): string {
  const memo: Memo = new Map();
  return hide(
    value,
    scans().flatMap(
      ({ late, chained }) => new Trace(value, chained, memo).run(late).hits,
    ),
  );
}
const isSerialized = (text: string): boolean => {
  if (!/^\s*[\[{]/.test(text)) return false;
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
};
function hiddenPlaces(
  value: string,
  scan: Scan,
  memo: Memo,
  passes = scan.passes ?? 1,
): Hit[] {
  const { early, late, chained } = scan;
  const run = new Trace(value, chained, memo);
  const assignments = (text: string): Hit[] =>
    new Trace(text, chained, memo).run(late).hits;
  const nested = (text: string): Hit[] =>
    serializedHits(text, (entry) => hiddenPlaces(entry, scan, memo, 1));
  for (let pass = 0; pass < passes; pass++) {
    const before = run.text;
    if (isSerialized(before)) run.apply(nested(before));
    else run.run(early).apply(betweenLines(run.text, assignments, nested));
    // A registered value that is part of the marker itself makes the text grow on every pass.
    if (run.text === before || run.text.length > 2 * value.length + 1000) break;
  }
  return run.hits;
}
// Runs one search over each line of JSON and the other over the text between such lines.
function betweenLines(
  value: string,
  between: (text: string) => Hit[],
  json: (line: string) => Hit[],
): Hit[] {
  const hits: Hit[] = [];
  const add = (offset: number, found: readonly Hit[]): void => {
    for (const hit of found)
      hits.push({ ...hit, start: hit.start + offset, end: hit.end + offset });
  };
  const lines = value.split(/(\r\n|\n|\r)/);
  let start = 0;
  let position = 0;
  for (let index = 0; index < lines.length; index += 2) {
    const line = lines[index]!;
    const next = position + line.length + (lines[index + 1] ?? "").length;
    if (isSerialized(line)) {
      add(start, between(value.slice(start, position)));
      add(position, json(line));
      start = next;
    }
    position = next;
  }
  add(start, between(value.slice(start)));
  return hits;
}
export function positionalSecretPairs(
  entries: readonly (readonly [string, unknown])[],
  secretName: (name: string) => boolean = isSecretKey,
): Set<number> {
  const sensitive = new Set<number>();
  const secretNames = new Set<number>();
  const laterSecret = new Set<number>();
  const followingValue = new Set<number>();
  let upcomingSecret = false;
  let nextValue: number | undefined;
  for (let index = entries.length - 1; index >= 0; index--) {
    const [key, value] = entries[index]!;
    if (upcomingSecret) laterSecret.add(index);
    if (isPairName(key) && typeof value === "string" && secretName(value)) {
      secretNames.add(index);
      if (nextValue !== undefined) followingValue.add(index);
      upcomingSecret = true;
      nextValue = undefined;
    } else if (isPairValue(key) && key.toLowerCase() !== "data") {
      upcomingSecret = false;
      nextValue = index;
    }
  }
  let pending: { index: number; name: boolean } | undefined;
  entries.forEach(([key], index) => {
    const name = isPairName(key);
    if (!name && (!isPairValue(key) || key.toLowerCase() === "data")) return;
    if (name && pending && !pending.name && followingValue.has(index)) {
      pending = { index, name };
      return;
    }
    if (
      name &&
      pending &&
      !pending.name &&
      !secretNames.has(index) &&
      laterSecret.has(index)
    )
      return;
    if (
      name &&
      pending?.name &&
      secretNames.has(pending.index) &&
      !secretNames.has(index)
    )
      return;
    if (pending && pending.name !== name) {
      const nameIndex = name ? index : pending.index;
      const valueIndex = name ? pending.index : index;
      if (secretNames.has(nameIndex)) sensitive.add(valueIndex);
      pending = undefined;
    } else pending = { index, name };
  });
  return sensitive;
}
export function redactedKeys(keys: readonly string[]): string[] {
  const used = new Set(keys);
  let index = 0;
  return keys.map((key) => {
    if (
      ![...secrets, ...memberCids].some((secret) => key.includes(secret)) &&
      redact(key) === key
    )
      return key;
    let replacement: string;
    do replacement = `[redacted-key-${++index}]`;
    while (used.has(replacement));
    used.add(replacement);
    return replacement;
  });
}
/** Whether serialized JSON repeats a member name, and the places to hide in it. leaf finds them in a decoded string. */
function serialized(
  text: string,
  leaf?: (entry: string) => Hit[],
  detectOnly = false,
): { duplicate: boolean; hits: Hit[] } {
  type Node = {
    start: number;
    end: number;
    entries?: { key: string; keyNode: Node; node: Node }[];
    children?: Node[];
  };
  let position = 0;
  let duplicate = false;
  const space = (): void => {
    while (/\s/.test(text[position] ?? "") && position < text.length)
      position++;
  };
  const parse = (): Node => {
    space();
    const start = position;
    const character = text[position];
    if (character === "{" || character === "[") {
      position++;
      const entries: { key: string; keyNode: Node; node: Node }[] = [];
      const children: Node[] = [];
      const keys = new Set<string>();
      space();
      while (text[position] !== (character === "{" ? "}" : "]")) {
        if (character === "{") {
          const key = parse();
          space();
          position++;
          const name = JSON.parse(text.slice(key.start, key.end)) as string;
          if (keys.has(name)) duplicate = true;
          keys.add(name);
          entries.push({
            key: name,
            keyNode: key,
            node: parse(),
          });
        } else children.push(parse());
        space();
        if (text[position] !== ",") break;
        position++;
      }
      position++;
      return { start, end: position, entries, children };
    }
    if (character === '"') {
      position++;
      while (text[position] !== '"') {
        if (text[position] === "\\") position++;
        position++;
      }
      position++;
    } else {
      while (position < text.length && !/[\s,\]}]/.test(text[position]!))
        position++;
    }
    return { start, end: position };
  };
  const root = parse();
  const hits: Hit[] = [];
  if (detectOnly) return { duplicate, hits };
  const visit = (
    node: Node,
    withinSecret: Hide = false,
    hideScalar: Hide = false,
  ): void => {
    if (node.entries?.length) {
      const named = node.entries.map(({ key, node: entry }) => [
        key,
        text[entry.start] === '"'
          ? (JSON.parse(text.slice(entry.start, entry.end)) as string)
          : undefined,
      ]) as [string, unknown][];
      const pairs = positionalSecretPairs(named, hidesKey);
      const vendorPairs = positionalSecretPairs(named, hidesVendorKey);
      const keys = redactedKeys(node.entries.map(({ key }) => key));
      for (const [
        index,
        { key, keyNode, node: entry },
      ] of node.entries.entries()) {
        if (keys[index] !== key)
          hits.push({
            start: keyNode.start,
            end: keyNode.end,
            mark: JSON.stringify(keys[index]),
          });
        const sensitive = kindOf(
          keyKind(key),
          vendorPairs.has(index),
          keys[index] !== key || redactText(key) !== key || pairs.has(index),
          withinSecret && isPairValue(key) ? withinSecret : false,
        );
        visit(entry, sensitive, sensitive);
      }
    }
    for (const child of node.children ?? [])
      visit(child, withinSecret, hideScalar);
    const scalar =
      !node.entries && !node.children && hideScalar
        ? text.slice(node.start, node.end)
        : undefined;
    if (
      scalar !== undefined &&
      !neverSecret(
        ({ null: null, true: true, false: false } as Record<string, unknown>)[
          scalar
        ],
      )
    ) {
      hits.push({
        start: node.start,
        end: node.end,
        mark: '"[redacted]"',
        vendor: hideScalar === "vendor" && scalar !== "null",
      });
    } else if (!node.entries && !node.children && text[node.start] === '"') {
      const original = JSON.parse(text.slice(node.start, node.end)) as string;
      if (leaf)
        for (const hit of inLiteral(
          text.slice(node.start, node.end),
          node.start,
          leaf(original),
        ))
          hits.push(hit);
      else {
        const cleaned = redact(original) as string;
        if (cleaned !== original)
          hits.push({
            start: node.start,
            end: node.end,
            mark: JSON.stringify(cleaned),
          });
      }
    } else if (
      !node.entries &&
      !node.children &&
      /[-0-9]/.test(text[node.start] ?? "")
    ) {
      const original = text.slice(node.start, node.end);
      const cleaned = redactNumber(original);
      if (cleaned !== original)
        hits.push({
          start: node.start,
          end: node.end,
          mark: JSON.stringify(cleaned),
        });
    }
  };
  visit(root);
  return { duplicate, hits };
}
const serializedHits = (text: string, leaf: (entry: string) => Hit[]): Hit[] =>
  serialized(text, leaf).hits;
export function hasDuplicateJsonMembers(text: string): boolean {
  return serialized(text, undefined, true).duplicate;
}
export function redactTokens(value: string): string {
  return replaceHits(value, search(value, TOKENS, [releasedTokens]));
}
const kindOf = (
  key: Hide,
  vendorPair: boolean,
  own: boolean,
  inherited: Hide,
): Hide => key || (vendorPair ? "vendor" : own ? "own" : inherited);
function redactValue(
  value: unknown,
  withinSecret: Hide = false,
  hideScalar: Hide = false,
  collapseSecretFields = false,
): unknown {
  if (value instanceof RawNumber) {
    const cleaned = redactNumber(value.text);
    hid(hideScalar, value);
    return hideScalar ? "[redacted]" : cleaned === value.text ? value : cleaned;
  }
  if (hideScalar && !object(value) && !Array.isArray(value)) {
    if (neverSecret(value)) return value;
    hid(hideScalar, value);
    return "[redacted]";
  }
  if (typeof value === "string") {
    if (nothingToHide(value)) return value;
    if (isSerialized(value)) return hide(value, serialized(value).hits);
    const memo: Memo = new Map();
    return hide(
      value,
      scans().flatMap((scan) => hiddenPlaces(value, scan, memo)),
    );
  }
  if (Array.isArray(value))
    return value.map((entry) =>
      redactValue(entry, withinSecret, hideScalar, collapseSecretFields),
    );
  if (object(value)) {
    const entries = Object.entries(value);
    const pairs = positionalSecretPairs(entries, hidesKey);
    const vendorPairs = positionalSecretPairs(entries, hidesVendorKey);
    const keys = redactedKeys(entries.map(([key]) => key));
    return Object.fromEntries(
      entries.map(([key, entry], index) => {
        const secretField = keyKind(key);
        const sensitive = kindOf(
          secretField,
          vendorPairs.has(index),
          keys[index] !== key || redactText(key) !== key || pairs.has(index),
          withinSecret && isPairValue(key) ? withinSecret : false,
        );
        const collapse =
          collapseSecretFields && secretField && !neverSecret(entry);
        if (collapse) hid(secretField, entry);
        return [
          keys[index]!,
          collapse
            ? "[redacted]"
            : redactValue(entry, sensitive, sensitive, collapseSecretFields),
        ];
      }),
    );
  }
  return value;
}
export function redact(value: unknown): unknown {
  return redactValue(value);
}
export class Raw {
  constructor(readonly text: string) {}
}
const rawEnvelopeFields = new Set([
  "preview",
  "run",
  "status",
  "content_type",
  "body",
  "error",
  "code",
  "upstream_status",
  "upstream_body",
]);
const rawPreviewFields = new Set([
  "profile",
  "origin",
  "method",
  "path",
  "query_sha256",
  "body_bytes",
  "body_sha256",
  "journal",
  "confirm",
  "body",
]);
const rawJournalFields = new Set([
  "run",
  "profile",
  "method",
  "path",
  "body_sha256",
  "phase",
  "outcome",
  "status",
  "timestamp",
]);
const rawGeneratedValues = new Set([
  "run",
  "status",
  "upstream_status",
  "code",
  "method",
  "query_sha256",
  "body_bytes",
  "body_sha256",
  "phase",
  "outcome",
  "timestamp",
]);
export function redactRawEnvelope(
  value: Record<string, unknown>,
  kind: "envelope" | "preview" | "journal" = "envelope",
): Record<string, unknown> {
  const fields =
    kind === "preview"
      ? rawPreviewFields
      : kind === "journal"
        ? rawJournalFields
        : rawEnvelopeFields;
  return Object.fromEntries(
    Object.entries(value).flatMap(([key, entry]) => {
      if (!fields.has(key))
        return Object.entries(
          redact({ [key]: entry }) as Record<string, unknown>,
        );
      if (key === "preview" && object(entry))
        return [[key, redactRawEnvelope(entry, "preview")]];
      return [[key, rawGeneratedValues.has(key) ? entry : redact(entry)]];
    }),
  );
}
function quote(value: string): string {
  return JSON.stringify(redactText(value)).replace(
    /[\u0000-\u001f]/g,
    (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
}
/** Whether a vendor secret was hidden in the current revealing scope. */
export const secretsHidden = (): boolean => vendorSecrets?.hidden === true;
/** alreadyHidden carries a secret hidden before the value reached render, such as in RTR output. */
export function render(
  value: Record<string, unknown>,
  help: readonly string[] = [],
  rawEnvelope = false,
  alreadyHidden = false,
): string {
  if (vendorSecrets) vendorSecrets.hidden = alreadyHidden;
  let output = "";
  let pending: Record<string, unknown> = {};
  const flush = (): void => {
    if (Object.keys(pending).length) {
      const numbers = new Map<string, string>();
      const prepare = (value: unknown): unknown => {
        if (value instanceof RawNumber) {
          const marker = `raw_number_${randomUUID().replaceAll("-", "")}`;
          numbers.set(marker, value.text);
          return marker;
        }
        if (Array.isArray(value)) return value.map(prepare);
        if (object(value))
          return Object.fromEntries(
            Object.entries(value).map(([key, entry]) => [key, prepare(entry)]),
          );
        return value;
      };
      let encoded = encode(
        prepare(
          rawEnvelope
            ? redactRawEnvelope(pending)
            : redactValue(pending, false, false, true),
        ),
      ).trimEnd();
      encoded = encoded.replace(
        /raw_number_[0-9a-f]{32}/g,
        (marker) => numbers.get(marker) ?? marker,
      );
      output += encoded + "\n";
    }
    pending = {};
  };
  for (const [key, entry] of Object.entries(value)) {
    if (entry === null || entry === undefined) continue;
    if (entry instanceof Raw) {
      flush();
      output += `${key}: ${redactText(entry.text)}\n`;
    } else pending[key] = entry;
  }
  flush();
  if (vendorSecrets?.hidden && !vendorSecrets.show && vendorSecrets.notice)
    help = [...help, SECRETS_HIDDEN];
  if (help.length)
    output += `help[${help.length}]: ${help.map(quote).join(",")}\n`;
  return output;
}
// A cut prefix of `full` that ends inside a marker stops before the marker instead.
export function keepMarkers(full: string, kept: string): string {
  const at = full.lastIndexOf("[redacted]", kept.length - 1);
  return at !== -1 && at + "[redacted]".length > kept.length
    ? kept.slice(0, at)
    : kept;
}
/** Vendor text inside an error: hidden by every vendor rule whatever showSecrets says, then cut without splitting a marker. */
export function errorText(text: string, maximum = 300): string {
  const saved = vendorSecrets;
  vendorSecrets = switchState({ showSecrets: false, secretsNotice: true });
  try {
    return truncate(String(redact(text)), maximum);
  } finally {
    vendorSecrets = saved;
  }
}
// Secrets are hidden before the cut, so no part of one survives it.
export function truncate(value: string, maximum = 800): string {
  value = String(redactValue(value));
  const points = Array.from(value);
  return points.length <= maximum
    ? value
    : `${keepMarkers(value, points.slice(0, maximum).join(""))}… (truncated, ${points.length} chars total)`;
}
