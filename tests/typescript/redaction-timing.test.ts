import assert from "node:assert/strict";
import { test } from "node:test";
import {
  redactAssignments,
  redactText,
  redactTokens,
  registerSecret,
} from "../../src/render.js";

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
