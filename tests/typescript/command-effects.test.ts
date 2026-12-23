import assert from "node:assert/strict";
import { test } from "node:test";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { commands } from "../../src/metadata.js";
import type { Command } from "../../src/metadata.js";
import {
  commandEffect,
  commandEffectsDocument,
} from "../../src/command-effects.js";
import { operation } from "../../src/transport/operations.js";

test("command effects file is generated from the command metadata", async () => {
  assert.equal(
    await readFile(resolve("command-effects.json"), "utf8"),
    JSON.stringify(commandEffectsDocument(), null, 2) + "\n",
  );
});
test("command effects label every shipped command once", () => {
  const rows = commandEffectsDocument().commands as { command: string }[];
  assert.deepEqual(
    rows.map((row) => row.command),
    commands.map((command) => command.name),
  );
});
test("command effects never call a command with a write operation a read", () => {
  for (const command of commands) {
    const row = commandEffect(command);
    const effects = command.operations.map((id) => operation(id).effect);
    if (
      row.effect === "read" &&
      effects.some((effect) => effect !== "read" && effect !== "graphql-query")
    )
      assert.fail(`${command.name} is labelled read`);
  }
  assert.equal(commandEffect(named("rtr run")).effect, "dynamic");
  assert.equal(commandEffect(named("identity graphql")).effect, "dynamic");
  assert.equal(
    commandEffect(named("identity traffic-exclusion remove")).effect,
    "write",
  );
  assert.equal(commandEffect(named("raw write")).effect, "write");
  assert.equal(commandEffect(named("search start")).effect, "write");
  assert.equal(commandEffect(named("setup hooks")).effect, "local");
});
test("an unreviewed command defaults to write", () => {
  const base = named("detection list");
  for (const operations of [[], ["StartSearchV1"], ["RTR_ExecuteCommand"]])
    assert.equal(
      commandEffect({ ...base, name: "synthetic new", operations }).effect,
      "write",
    );
  assert.equal(
    commandEffect({
      ...base,
      name: "synthetic new",
      operations: ["api_preempt_proxy_post_graphql"],
    }).effect,
    "write",
  );
});
function named(name: string): Command {
  return commands.find((command) => command.name === name)!;
}
