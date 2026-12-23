import assert from "node:assert/strict";
import { test } from "node:test";
import { spawn } from "node:child_process";
import { createSocket } from "node:dgram";
import { readFile, mkdtemp, rm } from "node:fs/promises";
import { createServer as proxyServer } from "node:http";
import { createServer as tcpServer, connect } from "node:net";
import type { Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  assertRead,
  executable,
  fake,
  outboundErrors,
  port,
  reset,
  run,
  wire,
} from "./harness.js";

test("netns outbound connections cannot leave the loopback-only namespace, including env-stripped children", async () => {
  assert.deepEqual(await outboundErrors(), ["ENETUNREACH", "ENETUNREACH"]);
});
test("netns TCP/TLS stall respects inherited budget and settles", async () => {
  reset();
  const baseline = await run(["auth", "status"]);
  assert.equal(baseline.code, 0, baseline.stdout);
  reset();
  const sockets = new Set<Socket>();
  const helloPrefix = Buffer.alloc(6);
  let received = 0;
  const stalled = tcpServer((socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });
  stalled.once("connection", (socket) => {
    socket.on("data", (chunk: Buffer) => {
      received += chunk.copy(helloPrefix, received);
    });
  });
  await new Promise<void>((resolve) => stalled.listen(0, "127.0.0.1", resolve));
  const address = stalled.address();
  assert.ok(address && typeof address === "object");
  try {
    const result = await run(
      ["search", "status", "synthetic-job", "--wait", "1"],
      { S01_DELIVERY_PORT: String(address.port) },
    );
    assert.match(result.stdout, /code: WAIT_TIMEOUT/);
    assert.deepEqual(
      [helloPrefix[0], helloPrefix[1], helloPrefix[5]],
      [0x16, 0x03, 0x01],
      "the listener never received a TLS ClientHello",
    );
    assert.ok(
      result.elapsed - baseline.elapsed < 1600,
      `invocation settled at ${result.elapsed} ms; startup baseline ${baseline.elapsed} ms`,
    );
    assert.equal(wire.length, 0);
  } finally {
    for (const socket of sockets) socket.destroy();
    await new Promise<void>((resolve) => stalled.close(() => resolve()));
  }
});
test("netns HTTP proxy uses CONNECT and carries the read only inside verified TLS", async () => {
  reset();
  let connects = 0;
  let tunneledBytes = 0;
  const proxy = proxyServer((_request, response) => {
    response.writeHead(500);
    response.end();
  });
  proxy.on("connect", (request, socket, head) => {
    assert.equal(request.url, "api.crowdstrike.com:443");
    assert.equal(head.length, 0);
    connects++;
    const upstream = connect(port, "127.0.0.1", () => {
      socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      socket.pipe(upstream);
      upstream.pipe(socket);
    });
    socket.on("data", (chunk: Buffer) => {
      tunneledBytes += chunk.length;
    });
    socket.on("error", () => upstream.destroy());
    upstream.on("error", () => socket.destroy());
    socket.once("close", () => upstream.destroy());
    upstream.once("close", () => socket.destroy());
  });
  await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", resolve));
  const address = proxy.address();
  assert.ok(address && typeof address === "object");
  try {
    assertRead(
      await run([], {
        FALCON_AXI_PROXY_URL: `http://127.0.0.1:${address.port}`,
        S01_TUNNEL_REPLY_FIRST: "1",
      }),
    );
    assert.equal(connects, 3);
    assert.ok(tunneledBytes > 0);
  } finally {
    await new Promise<void>((resolve) => proxy.close(() => resolve()));
  }
});
for (const route of ["direct", "proxy"])
  test(`netns ${route} connection reset after the response starts reports an interrupted response`, async () => {
    reset();
    fake.respondToken = (_request, response) => {
      response.writeHead(200, { "content-type": "application/json" });
      response.write("{");
      // A busy client needs time to read the headers, because a reset discards unread bytes.
      setTimeout(() => response.destroy(), 1000);
    };
    const relay = (socket: Socket, established = ""): void => {
      const upstream = connect(port, "127.0.0.1", () => {
        socket.write(established);
        socket.pipe(upstream);
        upstream.pipe(socket, { end: false });
      });
      socket.on("error", () => upstream.destroy());
      upstream.on("error", () => socket.destroy());
      upstream.once("close", () => socket.resetAndDestroy());
    };
    const server =
      route === "direct"
        ? tcpServer((socket) => relay(socket))
        : proxyServer().on("connect", (_request, socket: Socket) =>
            relay(socket, "HTTP/1.1 200 Connection Established\r\n\r\n"),
          );
    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", resolve),
    );
    const address = server.address();
    assert.ok(address && typeof address === "object");
    try {
      const result = await run([], {
        ...(route === "direct"
          ? { S01_DELIVERY_PORT: String(address.port) }
          : { FALCON_AXI_PROXY_URL: `http://127.0.0.1:${address.port}` }),
      });
      assert.match(result.stdout, /error: the Falcon response was interrupted/);
      assert.match(result.stdout, /code: NETWORK_UNREACHABLE/);
      assert.equal(result.code, 1);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
test("netns DNS blackhole: installed read settles within the inherited invocation budget", async () => {
  assert.equal(
    await readFile("/etc/resolv.conf", "utf8"),
    "nameserver 127.0.0.1\noptions timeout:3 attempts:1\n",
  );
  const home = await mkdtemp(join(tmpdir(), "falcon-dns-deadline-"));
  const dns = createSocket("udp4");
  let queries = 0;
  dns.on("message", () => {
    queries++;
  });
  await new Promise<void>((resolve) => dns.bind(53, "127.0.0.1", resolve));
  try {
    const started = performance.now();
    const child = spawn(
      executable,
      ["search", "status", "synthetic-job", "--wait", "1"],
      {
        env: {
          PATH: process.env.PATH,
          HOME: home,
          FALCON_AXI_CLIENT_ID: "synthetic-dns-deadline-client",
          FALCON_AXI_CLIENT_SECRET: "synthetic-dns-deadline-secret",
        },
      },
    );
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString();
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    const code = await new Promise<number | null>((resolve, reject) => {
      child.once("error", reject);
      child.once("close", resolve);
    });
    const settledMs = performance.now() - started;
    assert.equal(code, 1, stdout + stderr);
    assert.match(stdout, /code: WAIT_TIMEOUT/);
    assert.equal(stderr, "");
    assert.ok(queries > 0, "the resolver never queried the blackhole");
    assert.ok(settledMs < 1600, `settled at ${settledMs} ms`);
  } finally {
    await new Promise<void>((resolve) => dns.close(resolve));
    await rm(home, { recursive: true, force: true });
  }
});
