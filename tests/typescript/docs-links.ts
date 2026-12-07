import { readFileSync, statSync } from "node:fs";
import { dirname, resolve } from "node:path";

export function linkProblems(source: string, text: string): string[] {
  const problems: string[] = [];
  for (const [, link] of text.matchAll(/\[[^\]]*\]\(([^)]+)\)/g)) {
    if (link!.includes("://")) continue;
    const [path = "", anchor] = link!.split("#");
    const target = path ? resolve(dirname(source), decodeURI(path)) : source;
    if (!statSync(target, { throwIfNoEntry: false })?.isFile()) {
      problems.push(link!);
      continue;
    }
    if (anchor) {
      const content = readFileSync(target, "utf8");
      const slugs = new Set(
        [...content.matchAll(/^#+ (.+)$/gm)].map((match) =>
          match[1]!
            .toLowerCase()
            .replace(/[^\w\- ]/g, "")
            .replaceAll(" ", "-"),
        ),
      );
      for (const match of content.matchAll(/<a id="([^"]+)"/g))
        slugs.add(match[1]!);
      if (!slugs.has(anchor)) problems.push(link!);
    }
  }
  return problems;
}
