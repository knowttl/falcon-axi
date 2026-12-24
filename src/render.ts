import { encode } from "@toon-format/toon";
import { randomUUID } from "node:crypto";
import { normalizeJsonNumber, object, RawNumber } from "./core.js";

const secrets = new Set<string>();
// The URL forms, whose own percent escapes match in any case.
const escapedForms = new Set<string>();
type Form = { text: string; anyCase?: RegExp };
let forms: Form[] | undefined;
const memberCids = new Set<string>();
export function registerMemberCid(value: string): void {
  if (value) memberCids.add(value);
}
// Shorter values would also match ordinary base64 text.
const MIN_ENCODED_SECRET = 8;
export function registerSecret(value: string): void {
  if (value) {
    secrets.add(value);
    secrets.add(JSON.stringify(value).slice(1, -1));
    for (const form of [
      encodeURIComponent(value),
      new URLSearchParams({ value }).toString().slice(6),
    ]) {
      secrets.add(form);
      escapedForms.add(form);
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
    forms = undefined;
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
// Every match of every form is found first and the covered spans are hidden together,
// so a secret that starts or contains another one never leaves a part behind.
export function redactText(value: string): string {
  forms ??= [...secrets].map(compile);
  const spans: [number, number][] = [];
  for (const form of forms) {
    if (form.anyCase) {
      const pattern = form.anyCase;
      pattern.lastIndex = 0;
      for (let match; (match = pattern.exec(value)); ) {
        spans.push([match.index, match.index + match[0].length]);
        pattern.lastIndex = match.index + 1;
      }
    } else
      for (
        let at = value.indexOf(form.text);
        at !== -1;
        at = value.indexOf(form.text, at + 1)
      )
        spans.push([at, at + form.text.length]);
  }
  if (spans.length) {
    spans.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
    let output = "";
    let cursor = 0;
    let [start, end] = spans[0]!;
    for (const [from, to] of spans) {
      if (from < end) {
        end = Math.max(end, to);
        continue;
      }
      output += `${value.slice(cursor, start)}[redacted]`;
      cursor = end;
      [start, end] = [from, to];
    }
    value = `${output}${value.slice(cursor, start)}[redacted]${value.slice(end)}`;
  }
  for (const cid of memberCids)
    value = value.replaceAll(cid, (match, offset: number) =>
      /^:(?:ind|automated-lead):[^\s"'`,]+/.test(
        value.slice(offset + cid.length),
      )
        ? match
        : "[redacted]",
    );
  return value;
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
// A hosted run without showSecrets prints as release 1.4.0 did.
const hostedLegacy = (): boolean =>
  vendorSecrets
    ? !vendorSecrets.notice
    : /^(?:true|1)$/i.test(process.env.FALCON_AXI_HOSTED ?? "");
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
// A boolean or null holds no secret, except that a hosted run without showSecrets prints as release 1.4.0 did.
const neverSecret = (value: unknown): boolean =>
  (typeof value === "boolean" || value === null) && !hostedLegacy();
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
// whole also hides the rest of a value after a quoted part, such as password="[redacted]"rest, and a
// name written as a switch, --authorization=Basic ...
const assignmentFor = (keys: Iterable<string>, whole = false): RegExp =>
  new RegExp(
    `(?<![\\w.#-])(?:(${whole ? "-{0,2}" : ""}authorization)(["']?[ \\t]*[:=][ \\t]*)(?:[a-z][a-z0-9+.-]*[ \\t]+)?|(${[
      ...keys,
    ]
      .filter((key) => key !== "authorization")
      .map((key) => key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
      .join("|")})(["']?[ \\t]*[:=][ \\t]*)(?:bearer[ \\t]+)?)(${
      whole
        ? `(?:"(?:\\\\.|[^"\\\\])*"|'(?:\\\\.|[^'\\\\])*'|\\[redacted\\]|[^\\s,;&\\]})"'])+`
        : `"(?:\\\\.|[^"\\\\])*"|'(?:\\\\.|[^'\\\\])*'|(?:\\[redacted\\]|[^\\s,;&\\]})"'])+`
    })`,
    "gi",
  );
const assignment = assignmentFor(secretKeys);
const wholeAssignment = assignmentFor(secretKeys, true);
const ownAssignment = assignmentFor(
  [...secretKeys].filter((key) => !vendorSecretKeys.has(key)),
  true,
);
const lineBreak = /[\r\n]/g;
const lineEnd = (value: string, from: number): number => {
  lineBreak.lastIndex = from;
  return lineBreak.exec(value)?.index ?? value.length;
};
const foldedStart =
  /(?<![\w.#-])(-{0,2}authorization)(["']?[ \t]*[:=][ \t]*)/gi;
// One pass: a header that is not folded skips the rest of its line, so no text is scanned twice.
function redactFoldedAuthorization(value: string): string {
  let output = "";
  let cursor = 0;
  foldedStart.lastIndex = 0;
  for (let match; (match = foldedStart.exec(value)); ) {
    if (match[1]!.startsWith("-") && hostedLegacy()) continue;
    let end = lineEnd(value, foldedStart.lastIndex);
    const first = end;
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
    if (end !== first) {
      output += `${value.slice(cursor, match.index)}${match[1]}${match[2]}[redacted]`;
      cursor = end;
    }
    foldedStart.lastIndex = Math.max(end, foldedStart.lastIndex);
  }
  return output + value.slice(cursor);
}
// A name may follow - or --, as in --password=... or --api-key=...
const namedValue =
  /(?<![\w.#-])(--?)?([A-Za-z][\w.-]*)(["']?[ \t]*[:=][ \t]*)/g;
const valueAt =
  /(?:bearer[ \t]+)?((?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\[redacted\]|[^\s,;&\]})"'])+)/iy;
// PowerShell -Password value and -Token value, one value after the switch.
const switchValue =
  /(?<![\w.#-])(-(?:password|token)[ \t]+)("(?:`.|[^"`])*"|'(?:''|[^'])*'|[^\s"'`;|-][^\s"'`;|]*)/gi;
// name=value and name: value text whose name says it holds a secret, such as DB_PASSWORD=... or x-api-key: ...
function redactNamedValues(value: string): string {
  let output = "";
  let cursor = 0;
  namedValue.lastIndex = 0;
  for (let match; (match = namedValue.exec(value)); ) {
    const name = match[2]!;
    // Without a dash, the assignment rule already hid the tool's own names.
    const kind = keyKind(name);
    if (!kind || (secretKeys.has(name.toLowerCase()) && !match[1])) continue;
    valueAt.lastIndex = namedValue.lastIndex;
    const found = valueAt.exec(value);
    if (!found || (kind === "vendor" && STATUS_VALUE.test(found[1]!))) continue;
    hid(kind, found[1]);
    output += `${value.slice(cursor, namedValue.lastIndex)}[redacted]`;
    cursor = namedValue.lastIndex = valueAt.lastIndex;
  }
  return output + value.slice(cursor);
}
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
function redactUrlPasswords(value: string, hide: (secret: string) => void) {
  let output = "";
  let cursor = 0;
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
    hide(rest.slice(0, at));
    output += `${value.slice(cursor, start)}[redacted]`;
    cursor = urlPassword.lastIndex = start + at;
  }
  return output + value.slice(cursor);
}
export function redactAssignments(value: string): string {
  const extended = !hostedLegacy() && !vendorSecrets?.show;
  const text = redactFoldedAuthorization(value)
    .replace(
      /(?<![\w.#-])(-{0,2}authorization)(["']?[ \t]*[:=][ \t]*)(?:[a-z][a-z0-9+.-]*[ \t]+)?[\w-]+[ \t]*=[^\r\n]*/gi,
      (match, key: string, separator: string) =>
        key.startsWith("-") && hostedLegacy()
          ? match
          : `${key}${separator}[redacted]`,
    )
    .replace(
      vendorSecrets?.show
        ? ownAssignment
        : extended
          ? wholeAssignment
          : assignment,
      (
        _match,
        authorization: string,
        authSeparator: string,
        key: string,
        separator: string,
        secret: string,
      ) => {
        if (vendorSecretKeys.has(key?.toLowerCase() ?? ""))
          hid("vendor", secret);
        return `${authorization ?? key}${authSeparator ?? separator}[redacted]`;
      },
    );
  if (hostedLegacy()) return text;
  const named = redactNamedValues(text).replace(
    switchValue,
    (match, head: string, secret: string) => {
      const kind = keyKind(head.slice(1).trim());
      if (!kind || (kind === "vendor" && STATUS_VALUE.test(secret)))
        return match;
      hid(kind, secret);
      return `${head}[redacted]`;
    },
  );
  return extended
    ? redactUrlPasswords(named, (secret) => hid("vendor", secret))
    : named;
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
function redactSerialized(text: string, detectOnly = false): string | boolean {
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
  if (detectOnly) return duplicate;
  const edits: { start: number; end: number; value: string }[] = [];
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
          edits.push({
            start: keyNode.start,
            end: keyNode.end,
            value: JSON.stringify(keys[index]),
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
      hid(hideScalar, scalar === "null" ? null : scalar);
      edits.push({ start: node.start, end: node.end, value: '"[redacted]"' });
    } else if (!node.entries && !node.children && text[node.start] === '"') {
      const original = JSON.parse(text.slice(node.start, node.end)) as string;
      const cleaned = redact(original) as string;
      if (cleaned !== original)
        edits.push({
          start: node.start,
          end: node.end,
          value: JSON.stringify(cleaned),
        });
    } else if (
      !node.entries &&
      !node.children &&
      /[-0-9]/.test(text[node.start] ?? "")
    ) {
      const original = text.slice(node.start, node.end);
      const cleaned = redactNumber(original);
      if (cleaned !== original)
        edits.push({
          start: node.start,
          end: node.end,
          value: JSON.stringify(cleaned),
        });
    }
  };
  visit(root);
  const parts: string[] = [];
  let cursor = 0;
  for (const edit of edits) {
    parts.push(text.slice(cursor, edit.start), edit.value);
    cursor = edit.end;
  }
  parts.push(text.slice(cursor));
  return parts.join("");
}
export function hasDuplicateJsonMembers(text: string): boolean {
  return redactSerialized(text, true) as boolean;
}
// One pass per pattern: a JWT candidate consumes its whole run first, so no start position is rescanned.
export function redactTokens(value: string): string {
  return value
    .replace(
      /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/gi,
      "[redacted]",
    )
    .replace(/\beyJ[\w-]+(\.[\w-]+\.[\w-]+)?/gi, (run, rest?: string) =>
      rest === undefined ? run : "[redacted]",
    );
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
    if (/^\s*[\[{]/.test(value)) {
      let valid = false;
      try {
        JSON.parse(value);
        valid = true;
      } catch {
        valid = false;
      }
      if (valid) return redactSerialized(value) as string;
    }
    const cleaned = redactTokens(redactText(value));
    const lines = cleaned.split(/(\r\n|\n|\r)/);
    let output = "";
    let text = "";
    for (let index = 0; index < lines.length; index += 2) {
      const line = lines[index]!;
      const ending = lines[index + 1] ?? "";
      let serialized = false;
      if (/^\s*[\[{]/.test(line)) {
        try {
          JSON.parse(line);
          serialized = true;
        } catch {
          serialized = false;
        }
      }
      if (serialized) {
        output += redactAssignments(text) + redactSerialized(line) + ending;
        text = "";
      } else text += line + ending;
    }
    return output + redactAssignments(text);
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
// Secrets are hidden before the cut, so no part of one survives it. A hosted run without
// showSecrets hides only the own credential and tokens first.
export function truncate(value: string, maximum = 800): string {
  value = hostedLegacy()
    ? redactTokens(redactText(value))
    : String(redactValue(value));
  const points = Array.from(value);
  return points.length <= maximum
    ? value
    : `${keepMarkers(value, points.slice(0, maximum).join(""))}… (truncated, ${points.length} chars total)`;
}
