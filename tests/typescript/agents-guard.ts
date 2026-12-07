export const maxBytes = 4095;
export const maxLines = 24;

export const nonNegotiableTitles = [
  "Audit before editing.",
  "Enforce the constraint ladder.",
  "Prove checks before trusting them.",
  "Verify real behaviour.",
  "Match ceremony to stakes.",
  "Derive the design from observable contracts.",
] as const;

export const testQualitySentences = [
  "Write and review every test against these rules.",
  "Trust upstream invariants: do not test states that types, schemas or database constraints already rule out.",
  "Assert outcomes from an agreed source",
  "Mock only true external boundaries",
  "Test through the public interface: no private helpers",
  "Every assertion must be able to fail when the behaviour breaks",
] as const;

export const rulesMarker = "BEGIN canonical test-quality rules";

export const pointerLines = [
  "Read the canonical test-quality rules in the verification skill.",
  "**Test quality.** See docs/testing.md.",
  "Follow the bstack Non-negotiables in /bstack-mode.",
] as const;

export function measure(text: string): { bytes: number; lines: number } {
  const parts = text.split("\n");
  if (parts.length > 1 && parts[parts.length - 1] === "") parts.pop();
  return {
    bytes: Buffer.byteLength(text, "utf8"),
    lines: text === "" ? 0 : parts.length,
  };
}

export function budgetProblem(text: string): string | undefined {
  const { bytes, lines } = measure(text);
  if (bytes > maxBytes)
    return `AGENTS.md is ${bytes} bytes; the limit is strictly under 4096`;
  if (lines > maxLines)
    return `AGENTS.md has ${lines} lines; the limit is strictly under 25`;
  return undefined;
}

export function pastedBstackProblem(text: string): string | undefined {
  const titles = nonNegotiableTitles.filter((title) => text.includes(title));
  if (titles.length >= 2)
    return `AGENTS.md pastes bstack Non-negotiables: ${titles.join(" | ")}`;
  const sentences = testQualitySentences.filter((s) => text.includes(s));
  if (sentences.length >= 2)
    return `AGENTS.md pastes test-quality rules: ${sentences.join(" | ")}`;
  if (text.includes(rulesMarker))
    return `AGENTS.md contains the marker ${rulesMarker}`;
  return undefined;
}

export function forbiddenLineProblem(
  text: string,
  forbidden: string,
): string | undefined {
  const needle = forbidden.toLowerCase();
  const line = text.split("\n").find((l) => l.toLowerCase().includes(needle));
  return line === undefined
    ? undefined
    : `AGENTS.md contains the forbidden line: ${forbidden}`;
}
