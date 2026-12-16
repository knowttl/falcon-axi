import assert from "node:assert/strict";
import { chmod, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { verifyWindowsFile } from "../../src/windows-acl.js";

async function withPath<T>(
  names: readonly string[],
  body: (directory: string) => Promise<T>,
): Promise<T> {
  const directory = await mkdtemp(join(tmpdir(), "falcon-axi-pwsh-"));
  await chmod(directory, 0o700);
  for (const name of names) {
    await writeFile(
      join(directory, name),
      `#!/bin/sh\necho "${name}" >> "${directory}/invoked"\nexit 0\n`,
      { mode: 0o700 },
    );
  }
  const saved = process.env.PATH;
  process.env.PATH = directory;
  try {
    return await body(directory);
  } finally {
    process.env.PATH = saved;
    await rm(directory, { recursive: true, force: true });
  }
}

const invoked = (directory: string) =>
  readFile(join(directory, "invoked"), "utf8").catch(() => "");

if (process.platform !== "win32") {
  test("PowerShell resolution uses native pwsh when it is the only PowerShell on PATH", async () => {
    await withPath(["pwsh"], async (directory) => {
      assert.equal(await verifyWindowsFile(directory, false), true);
      assert.equal(await invoked(directory), "pwsh\n");
    });
  });
  test("PowerShell resolution never runs a Windows powershell.exe found on a Linux PATH", async () => {
    await withPath(["powershell.exe"], async (directory) => {
      assert.equal(await verifyWindowsFile(directory, false), false);
      assert.equal(await invoked(directory), "");
    });
  });
  test("PowerShell resolution prefers pwsh when both names are on PATH", async () => {
    await withPath(["powershell.exe", "pwsh"], async (directory) => {
      assert.equal(await verifyWindowsFile(directory, true), true);
      assert.equal(await invoked(directory), "pwsh\n");
    });
  });
}
