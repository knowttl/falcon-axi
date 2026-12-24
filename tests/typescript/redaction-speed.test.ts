import assert from "node:assert/strict";
import { test } from "node:test";
import {
  errorText,
  namesVendorSecret,
  redact,
  redactAssignments,
  redactText,
  redactTokens,
  registerSecret,
  render,
  revealingNow,
  SECRETS_HIDDEN,
  truncate,
} from "../../src/render.js";
import { RAW_METHODS } from "../../src/command-effects.js";
import { config, reset, run, value, wire } from "./harness.js";

// The single pattern that src/render.ts used before the split, kept here as the reference.
const previous = (text: string): string =>
  text.replace(
    /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)|\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/gi,
    "[redacted]",
  );

let seed = 20261223;
const random = (limit: number): number => {
  seed = (seed * 1103515245 + 12345) % 2147483648;
  return seed % limit;
};
const pieces = [
  "eyJ",
  "EYJ",
  "a",
  "Z9",
  "-",
  "_",
  ".",
  "..",
  " ",
  "\n",
  "=",
  '"',
  "-----BEGIN PRIVATE KEY-----",
  "-----BEGIN RSA PRIVATE KEY-----",
  "-----END PRIVATE KEY-----",
  "-----END RSA PRIVATE KEY-----",
];

test("the split token patterns redact exactly what the previous single pattern redacted", () => {
  for (let round = 0; round < 20000; round++) {
    let text = "";
    const length = 1 + random(24);
    for (let index = 0; index < length; index++)
      text += pieces[random(pieces.length)];
    assert.equal(redactTokens(text), previous(text), JSON.stringify(text));
  }
});

test("token redaction stays linear on long eyJ runs and unterminated private keys", () => {
  const inputs = [
    "eyJ" + "a.".repeat(1) + "eyJa-".repeat(40000),
    "eyJa.".repeat(40000),
    "-eyJ".repeat(40000),
    "-----BEGIN PRIVATE KEY-----".repeat(20000),
  ];
  for (const input of inputs) {
    const started = performance.now();
    redactTokens(input);
    assert.ok(performance.now() - started < 1000, input.slice(0, 40));
  }
});

test("text redaction with many registered secrets reuses one sorted list", () => {
  const values: string[] = [];
  for (let index = 0; index < 4000; index++) {
    const value = `synthetic-speed-secret-${index}-value`;
    registerSecret(value);
    values.push(value);
  }
  redactText("x");
  // The unit is one replacement pass over twice as many strings as were registered, so machine load cancels out.
  // Sorting the list on every call costs about as much again as the pass itself.
  const list = values.flatMap((value) =>
    Array.from({ length: 10 }, (_, index) => `${value}${"z".repeat(index)}`),
  );
  const unit = performance.now();
  for (let call = 0; call < 1000; call++) {
    let text = "x";
    for (const secret of list) text = text.replaceAll(secret, "[redacted]");
  }
  const pass = performance.now() - unit;
  const started = performance.now();
  for (let call = 0; call < 1000; call++) redactText("x");
  assert.ok(performance.now() - started < 0.7 * pass);
  const text = "synthetic-speed-secret-3999-value ".repeat(50);
  assert.doesNotMatch(redactText(text), /synthetic-speed-secret/);
});

test("raw write accepts exactly the methods labelled write and refuses every other method", async () => {
  assert.deepEqual(Object.keys(RAW_METHODS).sort(), [
    "DELETE",
    "GET",
    "PATCH",
    "POST",
    "PUT",
  ]);
  for (const method of ["OPTIONS", "HEAD", "GET", "TRACE"]) {
    reset();
    const result = await run([
      "raw",
      "write",
      "--method",
      method,
      "--path",
      "/example/entities/things/v1",
      "--config",
      config,
      "--profile",
      "reader",
    ]);
    assert.notEqual(result.code, 0);
    assert.equal(value(result.stdout).code, "VALIDATION_ERROR");
    assert.equal(wire.length, 0);
  }
});
test("truncation redacts before cutting and never splits a marker", async () => {
  const { keepMarkers, truncate } = await import("../../src/render.js");
  const own = "synthetic-truncation-secret-value";
  registerSecret(own);
  const jwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJzeW50aGV0aWMifQ.c2lnbmF0dXJl";
  for (const offset of [780, 790, 795, 799]) {
    for (const secret of [own, jwt]) {
      const cut = truncate(
        `${"x".repeat(offset)} ${secret} ${"y".repeat(400)}`,
      );
      assert.doesNotMatch(cut, /synthetic-trunc|eyJhbGci/);
      assert.doesNotMatch(cut, /\[(?:r|re|red|reda|redac|redact|redacte)?…/);
    }
  }
  assert.equal(keepMarkers("ab[redacted]cd", "ab[reda"), "ab");
  assert.equal(keepMarkers("ab[redacted]cd", "ab[redacted]c"), "ab[redacted]c");
});

const fastest = (text: string): number => {
  let best = Infinity;
  for (let round = 0; round < 3; round++) {
    const started = performance.now();
    redactAssignments(text);
    best = Math.min(best, performance.now() - started);
  }
  return best;
};
test("folded authorization redaction stays linear on hostile text", () => {
  for (const unit of [
    "authorization:",
    'authorization="',
    "authorization: x\n",
  ]) {
    const small = fastest(unit.repeat(Math.ceil(90000 / unit.length)));
    const large = fastest(unit.repeat(Math.ceil(900000 / unit.length)));
    // Ten times the text takes about ten times as long, and a quadratic scan about a hundred.
    assert.ok(
      large < 30 * Math.max(small, 1),
      `${JSON.stringify(unit)} ${small} ${large}`,
    );
  }
  assert.equal(
    redactAssignments(
      "authorization: Bearer synthetic-folded\n  synthetic-rest\nnext",
    ),
    "authorization: [redacted]\nnext",
  );
  assert.equal(
    redactAssignments("authorization: synthetic-plain\nz"),
    "authorization: [redacted]\nz",
  );
});

test("a placeholder beside a real secret never saves the secret", () => {
  delete process.env.FALCON_AXI_HOSTED;
  const alphabet =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+/.=-";
  const secret = (): string =>
    "Q" +
    Array.from(
      { length: 6 + random(14) },
      () => alphabet[random(alphabet.length)],
    ).join("");
  const names = [
    "password",
    "token",
    "secret",
    "DB_PASSWORD",
    "uninstall_token",
    "x-api-key",
  ];
  const separators = ["=", ": ", ":", " = "];
  for (let round = 0; round < 5000; round++) {
    const secrets: string[] = [];
    let value = "";
    const parts = 1 + random(5);
    for (let index = 0; index < parts; index++)
      if (random(2)) value += "[redacted]";
      else {
        const next = secret();
        secrets.push(next);
        value += next;
      }
    if (!secrets.length) {
      secrets.push(secret());
      value = `[redacted]${secrets[0]}`;
    }
    const text = `run ${names[random(names.length)]}${separators[random(separators.length)]}${value} done`;
    const output = String(redact(text));
    for (const hidden of secrets)
      assert.ok(
        !output.includes(hidden),
        `${JSON.stringify(text)} -> ${JSON.stringify(output)}`,
      );
    assert.match(output, /^run .*\[redacted\] done$/);
  }
});

test("the own secret is hidden after any percent prefix, plain, base64 and in every escape case", () => {
  const secret = "synthetic?own>key";
  registerSecret(secret);
  const upper = encodeURIComponent(secret);
  const base64 = Buffer.from(secret).toString("base64").replace(/=+$/, "");
  const forms = [
    secret,
    upper,
    upper.toLowerCase(),
    upper.replace(/%3E/, "%3e"),
    base64,
    base64.replaceAll("+", "-").replaceAll("/", "_"),
  ];
  for (const prefix of ["", "%", "%2", "%2f", "%%", "100%a"])
    for (const form of forms) {
      const output = redactText(`${prefix}${form} tail`);
      assert.equal(output, `${prefix}[redacted] tail`, `${prefix}${form}`);
    }
});

// The forms of one secret, built here independently of src/render.ts. Only URL forms have escapes that match in any case.
function referenceForms(secret: string): { text: string; escaped: boolean }[] {
  const forms = [
    { text: secret, escaped: false },
    { text: JSON.stringify(secret).slice(1, -1), escaped: false },
    { text: encodeURIComponent(secret), escaped: true },
    {
      text: new URLSearchParams({ value: secret }).toString().slice(6),
      escaped: true,
    },
  ];
  if (secret.length >= 8) {
    const bytes = Buffer.from(secret);
    const add = (text: string): void => {
      forms.push({ text, escaped: false });
      forms.push({
        text: text.replaceAll("+", "-").replaceAll("/", "_"),
        escaped: false,
      });
    };
    add(bytes.toString("base64").replace(/=+$/, ""));
    for (const offset of [0, 1, 2])
      add(
        Buffer.concat([Buffer.alloc(offset), bytes])
          .toString("base64")
          .slice(
            Math.ceil((offset * 8) / 6),
            Math.floor(((offset + bytes.length) * 8) / 6),
          ),
      );
  }
  return forms;
}
const formAt = (
  text: string,
  at: number,
  form: { text: string; escaped: boolean },
): boolean => {
  for (let index = 0; index < form.text.length; index++) {
    const found = text[at + index];
    const wanted = form.text[index]!;
    const escapeDigit =
      form.escaped &&
      /[A-F]/.test(wanted) &&
      [form.text[index - 1], form.text[index - 2]].includes("%");
    if (found !== wanted && !(escapeDigit && found === wanted.toLowerCase()))
      return false;
  }
  return true;
};
// Matches that overlap are hidden together as one marker. Matches that only touch keep one marker each, as before.
function reference(secrets: readonly string[], text: string): string {
  const folded = text.toUpperCase();
  const forms = secrets
    .flatMap(referenceForms)
    .filter((form) => form.text && folded.includes(form.text.toUpperCase()));
  const groups: [number, number][] = [];
  for (let at = 0; at < text.length; at++)
    for (const form of forms)
      if (formAt(text, at, form)) {
        const end = at + form.text.length;
        const last = groups.at(-1);
        if (last && at < last[1]) last[1] = Math.max(last[1], end);
        else groups.push([at, end]);
      }
  let output = "";
  let cursor = 0;
  for (const [from, to] of groups) {
    output += `${text.slice(cursor, from)}[redacted]`;
    cursor = to;
  }
  return output + text.slice(cursor);
}
const pick = <T>(items: readonly T[]): T => items[random(items.length)]!;
const anyCase = (text: string): string =>
  text.replace(/%[0-9A-F]{2}/g, (escape) =>
    [...escape].map((char) => (random(2) ? char.toLowerCase() : char)).join(""),
  );
test("two secrets where one starts, ends or contains the other leave no part of either", () => {
  const alphabet = "ab/?!S3+= %~";
  const word = (length: number): string =>
    Array.from({ length }, () => pick([...alphabet])).join("");
  const failures: string[] = [];
  // Secrets stay registered across rounds, so the reference knows all of them.
  const registered: string[] = [];
  for (let round = 0; round < 80; round++) {
    const long = `syn${word(6 + random(10))}`;
    const start = random(long.length - 4);
    const lead = word(3);
    const short = pick([
      long.slice(0, 4 + random(long.length - 4)),
      long.slice(start, start + 4 + random(6)),
      `${lead}${long.slice(0, 4)}`,
    ]);
    registerSecret(long);
    registerSecret(short);
    registered.push(long, short);
    // The text holds the long secret, or the lead of the short one right before it, in one form.
    for (const body of [long, `${lead}${long}`])
      for (const [index, form] of referenceForms(body).entries()) {
        if (index >= referenceForms(long).length) continue;
        for (const prefix of ["", "%", "%2", "%2f", "%%", "100%a"]) {
          const text = `${prefix}${anyCase(form.text)} tail`;
          const expected = reference(registered, text);
          const output = redactText(text);
          if (output !== expected)
            failures.push(
              `${JSON.stringify([long, short, text])} ${output} ${expected}`,
            );
        }
      }
  }
  assert.deepEqual(failures.slice(0, 5), []);
});
test("the word right before the secret word decides whether a name holds a secret", () => {
  for (const name of [
    "resp.next_token",
    "meta.next_token",
    "auth.has_password",
    "prev_token",
    "previous_token",
    "resume_token",
    "scroll_token",
    "sync_token",
    "nextToken",
    "is_secret_key",
  ])
    assert.equal(namesVendorSecret(name), false, name);
  for (const name of [
    "uninstall_token",
    "x-api-key",
    "AWS_SECRET_ACCESS_KEY",
    "client_secret",
    "resp.webhook_secret",
    "userPassword",
    "prev_password",
    "previous_api_key",
    "previousClientSecret",
    "sync_secret",
    "expired_password",
    "prev_access_token",
    "last_api_token",
    "sync_auth_token",
    "next_access_token",
    "marker_session_token",
    "revoked_api_key",
    "invalid_token",
  ])
    assert.equal(namesVendorSecret(name), true, name);
});
test("a boolean, null or status word is never hidden as a secret", () => {
  assert.deepEqual(
    redact({
      password: true,
      secret: null,
      uninstall_token: false,
      note: "Invalid uninstall_token: expired",
    }),
    {
      password: true,
      secret: null,
      uninstall_token: false,
      note: "Invalid uninstall_token: expired",
    },
  );
  assert.equal(
    redactAssignments("uninstall_token: synthetic-real"),
    "uninstall_token: [redacted]",
  );
});
test("vendor text hides switch and quoted forms but leaves /p: alone", () => {
  for (const [text, expected] of [
    ['password="[redacted]"synthetic-rest', "password=[redacted]"],
    ["run --password=synthetic-flag now", "run --password=[redacted] now"],
    ["run --api-key=synthetic-flag now", "run --api-key=[redacted] now"],
    [
      "pip install git+https://user:synthetic@pass@host/x",
      "pip install git+https://user:[redacted]@host/x",
    ],
    [
      "Connect -Password synthetic-ps -Force",
      "Connect -Password [redacted] -Force",
    ],
    ["Connect -Token synthetic-ps", "Connect -Token [redacted]"],
    ["Connect -Token:synthetic-ps -Force", "Connect -Token:[redacted] -Force"],
    ["run --client_secret=synthetic now", "run --client_secret=[redacted] now"],
    ["run -token=synthetic now", "run -token=[redacted] now"],
    [
      "run --authorization=Bearer synthetic now",
      "run --authorization=[redacted] now",
    ],
    [
      '{"url":"https://user:synthetic@host","email":"alice@example.com"}',
      '{"url":"https://user:[redacted]@host","email":"alice@example.com"}',
    ],
    [
      "url=https://user:syn@thetic@host;notify=ops@example.com",
      "url=https://user:[redacted]@host;notify=ops@example.com",
    ],
    [
      "https://user:syn,thetic'x@host/a, ops@example.com",
      "https://user:[redacted]@host/a, ops@example.com",
    ],
    [
      '{"url":"https://host:8080","email":"alice@example.com"}',
      '{"url":"https://host:8080","email":"alice@example.com"}',
    ],
    [
      '{"url":"https://user:syn,the@tic@host","email":"alice@example.com"}',
      '{"url":"https://user:[redacted]@host","email":"alice@example.com"}',
    ],
    [
      "https://user:p,q@r@host,alice@example.com",
      "https://user:[redacted]@host,alice@example.com",
    ],
    ['https://user:a"b@c@host', "https://user:[redacted]@host"],
    ["https://user:,synthetic@host", "https://user:[redacted]@host"],
    ["https://user:'synthetic@host", "https://user:[redacted]@host"],
    ["https://user:@synthetic@host", "https://user:[redacted]@host"],
    [
      '{"url":"https://user:open","email":"alice@example.com"}',
      '{"url":"https://user:open","email":"alice@example.com"}',
    ],
    [
      '{\\"url\\":\\"https://user:synthetic@host\\",\\"email\\":\\"alice@example.com\\"}',
      '{\\"url\\":\\"https://user:[redacted]@host\\",\\"email\\":\\"alice@example.com\\"}',
    ],
    [
      "https://host:8080,alice@example.com",
      "https://host:8080,alice@example.com",
    ],
    [
      "https://[2001:db8::1]:8080,alice@example.com",
      "https://[2001:db8::1]:8080,alice@example.com",
    ],
    [
      "https://user:synthetic@[2001:db8::1]:8080,alice@example.com",
      "https://user:[redacted]@[2001:db8::1]:8080,alice@example.com",
    ],
    ["https://[redacted]:synthetic@host", "https://[redacted]:[redacted]@host"],
    [
      String.raw`{"path":"c:\\","url":"https://user:open\\",a@b"}`,
      String.raw`{"path":"c:\\","url":"https://user:open\\",a@b"}`,
    ],
    [
      String.raw`{"url":"https://user:synthetic@host\\",a@b"}`,
      String.raw`{"url":"https://user:[redacted]@host\\",a@b"}`,
    ],
    [
      String.raw`{\"url\":\"https://user:synthetic@host\\\\\",a@b\"}`,
      String.raw`{\"url\":\"https://user:[redacted]@host\\\\\",a@b\"}`,
    ],
    [
      String.raw`https://user:syn@thetic\,more@host`,
      "https://user:[redacted]@host",
    ],
    [
      String.raw`{"url":"https://user:syn@thetic\"more@host"}`,
      '{"url":"https://user:[redacted]@host"}',
    ],
    [
      "https://[2001:db8::1],alice@example.com",
      "https://[2001:db8::1],alice@example.com",
    ],
    ...[
      "[2001:db8::1].name:synthetic",
      "[2001:db8::1]%20:synthetic",
      "[2001:db8::1]:synthetic",
      "[2001:db8::1]:8080synthetic",
      "[2001:db8::1]:8080:synthetic",
    ].map((user) => [`https://${user}@host`, "https://[2001:[redacted]@host"]),
    [
      "https://[2001:db8::1]name:synthetic@host",
      "https://[2001:[redacted]@host",
    ],
    [
      "https://[fe80::1%25eth0]:8080,alice@example.com",
      "https://[fe80::1%25eth0]:8080,alice@example.com",
    ],
    [
      String.raw`foo\\"https://user:open","x":"a@b"`,
      String.raw`foo\\"https://user:open","x":"a@b"`,
    ],
    [
      String.raw`{"url":"https://user:syn\"the@tic@host","x":"a@b"}`,
      String.raw`{"url":"https://user:[redacted]@host","x":"a@b"}`,
    ],
    [
      String.raw`{\"url\":\"https://user:syn\\\"the@tic@host\",\"x\":\"a@b\"}`,
      String.raw`{\"url\":\"https://user:[redacted]@host\",\"x\":\"a@b\"}`,
    ],
    [
      "run --authorization=Basic synthetic now",
      "run --authorization=[redacted] now",
    ],
    [
      "run -authorization:ApiKey synthetic now",
      "run -authorization:[redacted] now",
    ],
    [
      'run --authorization=Digest username="a", response="synthetic"',
      "run --authorization=[redacted]",
    ],
    [
      "run --authorization: Bearer synthetic\n  synthetic-rest\nnext",
      "run --authorization: [redacted]\nnext",
    ],
    [
      "run --token=expired -Token expired --client_secret=unknown",
      "run --token=[redacted] -Token [redacted] --client_secret=[redacted]",
    ],
    [
      'DB_PASSWORD="expired" DB_PASSWORD=expired',
      "DB_PASSWORD=[redacted] DB_PASSWORD=expired",
    ],
    ["msbuild /p:Configuration=Release", "msbuild /p:Configuration=Release"],
  ] as const)
    assert.equal(redactAssignments(text), expected, text);
});
test("a hosted run leaves an authorization switch as release 1.4.0 did", () => {
  for (const text of [
    "run --authorization: Bearer synthetic\n  synthetic-rest\nnext",
    'run -authorization:Digest username="a", response="synthetic"',
    "https://user:synthetic@host/x",
  ])
    assert.equal(
      revealingNow({ secretsNotice: false }, () => redactAssignments(text)),
      text,
    );
});
test("an own-named switch is hidden without a notice, also with showSecrets", () => {
  const text = "run --client_secret=synthetic-switch -Token synthetic-ps";
  const hidden = revealingNow({ secretsNotice: true }, () =>
    render({ result: { text } }),
  );
  const shown = revealingNow({ showSecrets: true }, () =>
    render({ result: { text } }),
  );
  for (const output of [hidden, shown]) {
    assert.doesNotMatch(output, /synthetic-(?:switch|ps)/);
    assert.doesNotMatch(output, /Falcon returned secret values/);
  }
});
test("vendor text inside an error is hidden whatever showSecrets says, then cut without splitting a marker", () => {
  const text = revealingNow({ showSecrets: true }, () =>
    errorText(
      `${"x".repeat(270)} https://user:synthetic-error-pass@host/x ${"y".repeat(50)}`,
    ),
  );
  assert.doesNotMatch(text, /synthetic-error/);
  assert.doesNotMatch(text, /\[redac(?!ted\])/);
  assert.match(text, /truncated/);
});
test("the tool's own secret or blank text under a secret name adds no notice", () => {
  registerSecret("synthetic-own-notice-secret");
  for (const password of ["synthetic-own-notice-secret", "   "]) {
    const output = revealingNow({ secretsNotice: true }, () =>
      render({ result: { password } }),
    );
    assert.doesNotMatch(
      output,
      new RegExp(SECRETS_HIDDEN.slice(0, 30)),
      password,
    );
  }
  const real = revealingNow({ secretsNotice: true }, () =>
    render({ result: { password: "synthetic-vendor" } }),
  );
  assert.match(real, /Falcon returned secret values/);
});
test("truncate hides a vendor secret that the cut would split", () => {
  const output = truncate(
    `${"x".repeat(776)} https://user:synthetic-straddle@host/x`,
  );
  assert.doesNotMatch(output, /user:synth/);
  assert.match(output, /truncated/);
});
