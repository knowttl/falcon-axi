import { spawnSync } from "node:child_process";
import type { SpawnSyncReturns } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const blackholeResolver =
  "nameserver 127.0.0.1\noptions timeout:3 attempts:1\n";

export type NetnsRun =
  | { mechanism: string; result: SpawnSyncReturns<string> }
  | { unavailable: string };

const root = fileURLToPath(new URL("../../../", import.meta.url)).replace(
  /\/$/,
  "",
);

function failureDetail(
  command: string,
  result: SpawnSyncReturns<string>,
): string {
  return (
    result.error?.message ??
    (result.stderr?.trim().split("\n")[0] ||
      `${command} exited with status ${result.status}`)
  );
}

function failure(
  command: string,
  args: string[],
  input?: Buffer,
): string | undefined {
  const result = spawnSync(command, args, {
    input,
    encoding: "utf8",
    stdio: ["pipe", "pipe", input ? "inherit" : "pipe"],
  });
  return result.status === 0 ? undefined : failureDetail(command, result);
}

export function runNodeInNetns(
  args: string[],
  env: Record<string, string>,
): NetnsRun {
  if (process.platform !== "linux")
    return {
      unavailable: `${process.platform} has no Linux network namespaces`,
    };
  const directory = mkdtempSync(join(tmpdir(), "falcon-netns-"));
  try {
    const resolver = join(directory, "resolv.conf");
    writeFileSync(resolver, blackholeResolver, { mode: 0o644 });
    const setup = [
      "--user",
      "--map-root-user",
      "--net",
      "--mount",
      "/bin/sh",
      "-c",
      [
        "/usr/sbin/ip link set lo up || exit 1",
        "resolver_target=$(readlink -f /etc/resolv.conf) || exit 1",
        "for directory in /run/systemd/resolve /run/nscd; do",
        '  [ -d "$directory" ] || continue',
        '  mount -t tmpfs tmpfs "$directory" || exit 1',
        '  case "$resolver_target" in',
        '    "$directory"/*) mkdir -p "${resolver_target%/*}" && touch "$resolver_target" || exit 1 ;;',
        "  esac",
        "done",
        'mount --bind "$0" "$resolver_target" && exec "$@"',
      ].join("\n"),
      resolver,
    ];
    const unshare = failure("unshare", [...setup, "true"]);
    if (!unshare)
      return {
        mechanism: "unshare",
        result: spawnSync("unshare", [...setup, process.execPath, ...args], {
          cwd: root,
          encoding: "utf8",
          env: { ...env, PATH: process.env.PATH ?? "", HOME: directory },
        }),
      };
    const dockerfile = readFileSync(join(root, "scripts/netns.Dockerfile"));
    const image = `falcon-axi-netns:${createHash("sha256").update(dockerfile).digest("hex").slice(0, 12)}`;
    const docker =
      failure("docker", ["info", "--format", "{{.ServerVersion}}"]) ??
      (failure("docker", ["image", "inspect", image]) &&
        failure("docker", ["build", "--tag", image, "-"], dockerfile));
    if (docker)
      return { unavailable: `unshare: ${unshare}; docker: ${docker}` };
    const result = spawnSync(
      "docker",
      [
        "run",
        "--rm",
        "--init",
        "--pull",
        "never",
        "--network",
        "none",
        "--user",
        `${process.getuid!()}:${process.getgid!()}`,
        "--tmpfs",
        "/tmp:mode=1777,exec",
        "--volume",
        `${root}:${root}:ro`,
        "--volume",
        `${resolver}:/etc/resolv.conf:ro`,
        "--workdir",
        root,
        ...Object.entries({ ...env, HOME: "/tmp" }).flatMap(([name, value]) => [
          "--env",
          `${name}=${value}`,
        ]),
        image,
        "node",
        ...args,
      ],
      { encoding: "utf8" },
    );
    if (result.error || [125, 126, 127].some((code) => code === result.status))
      return {
        unavailable: `unshare: ${unshare}; docker run: ${failureDetail("docker", result)}`,
      };
    return { mechanism: `docker --network none (${image})`, result };
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}
