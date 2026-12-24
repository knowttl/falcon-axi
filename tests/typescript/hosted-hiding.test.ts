import assert from "node:assert/strict";
import { afterEach, test } from "node:test";

type Renderer = typeof import("../../src/render.js");
// Registered secrets live in the module, so every case loads its own copy.
let copies = 0;
async function renderer(...secrets: string[]): Promise<Renderer> {
  const url = new URL(`../../src/render.js?copy=${++copies}`, import.meta.url)
    .href;
  const module = (await import(url)) as Renderer;
  for (const secret of secrets) module.registerSecret(secret);
  return module;
}
afterEach(() => {
  delete process.env.FALCON_AXI_HOSTED;
});
const unset = { secretsNotice: false };
const off = { showSecrets: false, secretsNotice: true };
const on = { showSecrets: true, secretsNotice: true };

// The text rules of release 1.4.0 as it ran them, one after another. This copy never changes.
const keys =
  "access_token|client_id|client_secret|member_cid|token|cid|customer_id|#repo\\.cid|children_cids|clientsecret|clientid|membercid|refresh_token|privatekey|password|passwd|passphrase|secret|api_key|apikey|private_key|secret_key|access_key|sig|accountkey";
const assignment = new RegExp(
  `(?<![\\w.#-])(?:(authorization)(["']?[ \\t]*[:=][ \\t]*)(?:[a-z][a-z0-9+.-]*[ \\t]+)?|(${keys})(["']?[ \\t]*[:=][ \\t]*)(?:bearer[ \\t]+)?)(\\[redacted\\]|"(?:\\\\.|[^"\\\\])*"|'(?:\\\\.|[^'\\\\])*'|[^\\s,;&\\]})"']+)`,
  "gi",
);
function released(text: string, secrets: readonly string[]): string {
  const forms = new Set(
    secrets.flatMap((secret) => [
      secret,
      JSON.stringify(secret).slice(1, -1),
      encodeURIComponent(secret),
      new URLSearchParams({ secret }).toString().slice(7),
    ]),
  );
  for (const form of [...forms].sort((a, b) => b.length - a.length))
    text = text.replaceAll(form, "[redacted]");
  return text
    .replace(
      /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)|\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/gi,
      "[redacted]",
    )
    .replace(
      /(?<![\w.#-])(authorization)(["']?[ \t]*[:=][ \t]*)[^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)+/gi,
      "$1$2[redacted]",
    )
    .replace(
      /(?<![\w.#-])(authorization)(["']?[ \t]*[:=][ \t]*)(?:[a-z][a-z0-9+.-]*[ \t]+)?[\w-]+[ \t]*=[^\r\n]*/gi,
      "$1$2[redacted]",
    )
    .replace(
      assignment,
      (_match, auth?: string, a?: string, key?: string, b?: string) =>
        `${auth ?? key}${a ?? b}[redacted]`,
    );
}

test("a hosted run hides at least what the rules of release 1.4.0 hid in seeded vendor text", async () => {
  let state = 20261224;
  const random = (limit: number): number => {
    state = (state + 0x6d2b79f5) | 0;
    let next = Math.imul(state ^ (state >>> 15), 1 | state);
    next = (next + Math.imul(next ^ (next >>> 7), 61 | next)) ^ next;
    return Math.floor((((next ^ (next >>> 14)) >>> 0) / 4294967296) * limit);
  };
  const pick = <T>(items: readonly T[]): T => items[random(items.length)]!;
  process.env.FALCON_AXI_HOSTED = "1";
  let hidden = 0;
  for (let round = 0; round < 40; round++) {
    let count = 0;
    const words: string[] = [];
    // No word is part of another one or of the text around it.
    const word = (): string => {
      const next = `Q${String(1000 * round + count++).padStart(6, "0")}z`;
      words.push(next);
      return next;
    };
    const secrets = [
      pick([word(), `${word()}/+`, `${word()}"x`, `${word()} y`]),
      ...(random(2)
        ? [pick(["https", "sig", "encrypted", "5", "true", "eyJ", "act", "="])]
        : []),
    ];
    const { redact, render, revealingNow } = await renderer(...secrets);
    const own = (): string => {
      const secret = pick(secrets);
      return pick([
        secret,
        encodeURIComponent(secret),
        JSON.stringify(secret).slice(1, -1),
        Buffer.from(secret).toString("base64"),
      ]);
    };
    const value = (): string =>
      pick([
        word,
        own,
        () => `"${word()}"`,
        () => `'${word()} ${word()}'`,
        () => `"${word()}\\"${word()}"`,
        () => "[redacted]",
        () => `[redacted]${word()}`,
        () => `${word()}[redacted]`,
        () => `Bearer ${word()}`,
        () => `eyJ${word()}.${word()}.${word()}`,
        () => `username="${word()}", response="${word()}"`,
      ])();
    const named = (): string =>
      `${pick(["", "", "-", '"', "'", "#", ".", "&", "?"])}${pick(["password", "secret", "token", "client_secret", "apiKey", "api-key", "DB_PASSWORD", "sig", "AccountKey", "Authorization", "#repo.cid", "uninstall_token", "name"])}${pick(["=", ":", ": ", " = ", '": "', '\\":\\"'])}${value()}`;
    const url = (): string =>
      `https://user:${word()}@host/a?sig=${value()}&x=${word()}#${named()}`;
    const block = (): string =>
      `-----BEGIN ${pick(["", "RSA "])}PRIVATE KEY-----${pick(["\n", "\r\n", "\\n", ""])}${word()}${pick(["\n-----END PRIVATE KEY-----", ""])}`;
    for (let index = 0; index < 40; index++) {
      let text = "";
      for (let part = 1 + random(5); part > 0; part--)
        text += `${pick([named, named, named, url, block, own, word])()}${pick(["", "", " ", ",", ";", "&", "\n", "\n ", '"', "'", ".", "-", "]"])}`;
      const once = released(text, secrets);
      const twice = released(once, secrets);
      const error = { error: "refused", upstream_body: { errors: [text] } };
      const shown = [unset, off].flatMap((profile) =>
        revealingNow(profile, () => [
          [once, String(redact(text))],
          [once, render({ result: { text } })],
          [once, render(error, [], true)],
          [twice, render({ result: { text: redact(text) } })],
        ]),
      );
      for (const [before, after] of shown as [string, string][])
        for (const gone of words)
          if (text.includes(gone) && !before.includes(gone)) {
            hidden++;
            assert.ok(
              !after.includes(gone),
              JSON.stringify({ secrets, text, before, after }),
            );
          }
    }
  }
  assert.ok(hidden > 5000, String(hidden));
});

test("one rule never takes away what another rule needs", async () => {
  for (const [secrets, text, gone] of [
    [[], 'password=[redacted]secret="ZVALUE"', "ZVALUE"],
    [[], "password=[redacted]secret='ZVALUE'", "ZVALUE"],
    // The start of a key block was the third part of a token.
    [[], "eyJa.ZVALUE.-----BEGIN PRIVATE KEY-----", "ZVALUE"],
    // The first pass hides the quote that kept the outer value open.
    [[], 'apiKey:"ZVALUEsecret="membercid="', "ZVALUE"],
    [["sig"], "https://host/?sig=ZVALUE", "ZVALUE"],
    [["true"], "eyJtrue.ZVALUE.trueZ", "ZVALUE"],
    [["BEGIN"], "-----BEGIN PRIVATE KEY-----ZVALUE", "ZVALUE"],
    [["password"], 'password="ZVALUE" x', "ZVALUE"],
    [["5"], '{"password":5,"note":"password=ZVALUE5"}', "ZVALUE"],
    [["5"], 'x\n{"secret":["ZVALUE",5]}\n', "ZVALUE"],
  ] as const) {
    const { redact, render, revealingNow } = await renderer(...secrets);
    for (const [name, output] of revealingNow(unset, () => [
      ["output", render({ result: { text } })],
      ["error", render({ error: "refused", upstream_body: text }, [], true)],
      ["stored", render({ result: { text: redact(redact(text)) } })],
    ]) as [string, string][])
      assert.ok(!output.includes(gone), `${name} ${text} -> ${output}`);
  }
});

test("text without a separator still meets every rule that needs none", async () => {
  const { redact, revealingNow } = await renderer("synthetic-own");
  for (const [text, hidden] of [
    ["set -Password\tZVALUE now", "set -Password\t[redacted] now"],
    ["set -TOKEN ZVALUE now", "set -TOKEN [redacted] now"],
    ["a EYJa.ZVALUE.b c", "a [redacted] c"],
    ["a -----begin private key-----ZVALUE", "a [redacted]"],
    ["a synthetic-own b", "a [redacted] b"],
    ["a plain text", "a plain text"],
  ] as const)
    assert.equal(
      revealingNow(off, () => redact(text)),
      hidden,
    );
});

test("a second pass over hidden text changes nothing, also when a secret is part of the marker", async () => {
  const { redact, revealingNow } = await renderer("red", "synthetic-long-own");
  for (const profile of [unset, off, on])
    revealingNow(profile, () => {
      const text =
        'client_secret="red one" synthetic-long-own red\n{"token":["a",1]}\nend';
      const once = redact(text);
      assert.equal(
        once,
        `client_secret=[redacted] [redacted] [redacted]\n{"token":["[redacted]","[redacted]"]}\nend`,
      );
      assert.equal(redact(once), once);
    });
});

test("showSecrets false in a hosted run hides every value release 1.4.0 hid, booleans and null too", async () => {
  const { redact, revealingNow } = await renderer();
  const record = {
    password: true,
    secret: null,
    note: 'x\n{"api_key":false}',
    uninstall_token: "synthetic",
  };
  const hide = (profile: typeof off): unknown =>
    revealingNow(profile, () => redact(record));
  const readable = { ...record, uninstall_token: "[redacted]" };
  assert.deepEqual(hide(off), readable);
  process.env.FALCON_AXI_HOSTED = "1";
  assert.deepEqual(hide(off), {
    password: "[redacted]",
    secret: "[redacted]",
    note: 'x\n{"api_key":"[redacted]"}',
    uninstall_token: "[redacted]",
  });
  assert.deepEqual(hide(on), record);
});

test("showSecrets shows vendor values beside the tool's own hidden credential", async () => {
  const { redact, revealingNow } = await renderer("synthetic-own-credential");
  assert.equal(
    revealingNow(on, () =>
      redact(
        'password="shown" secret=shown-too DB_PASSWORD=shown https://user:shown@host/?sig=shown synthetic-own-credential client_secret=x"y"',
      ),
    ),
    'password="shown" secret=shown-too DB_PASSWORD=shown https://user:shown@host/?sig=shown [redacted] client_secret=[redacted]',
  );
});

test("a preview hides a value before the cut in a hosted run", async () => {
  const { truncate, revealingNow } = await renderer();
  const cut = revealingNow(unset, () =>
    truncate(`${"x".repeat(40)} password="ZVALUE and more" tail`, 60),
  );
  assert.equal(
    cut,
    `${"x".repeat(40)} password=[redacted]… (truncated, 65 chars total)`,
  );
});
