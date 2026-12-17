import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import {
  convertV4MiniflareOptions,
  Miniflare,
  Response as MFResponse,
} from "miniflare";
import { build } from "esbuild";
import { generateKeyPair, exportJWK, SignJWT } from "jose";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  readFile,
  stat,
  writeFile,
  mkdtemp,
  rm,
  mkdir,
} from "node:fs/promises";
import { execFile, spawnSync } from "node:child_process";
import { promisify } from "node:util";
import { createServer } from "node:net";

const issuer = "https://test.cloudflareaccess.com",
  email = "owner@example.org",
  audience = "pdrop-test";
const { privateKey, publicKey } = await generateKeyPair("RS256");
function sign(address = email, aud = audience) {
  return new SignJWT({ email: address })
    .setProtectedHeader({ alg: "RS256", kid: "test" })
    .setAudience(aud)
    .setIssuer(issuer)
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(privateKey);
}
const jwt = await sign();
let mf, origin;
const tmp = await mkdtemp(join(tmpdir(), "pdrop-test-"));
const sessionEnv = {
  ...process.env,
  XDG_CONFIG_HOME: tmp,
  DBUS_SESSION_BUS_ADDRESS: "",
  CI: "1",
};
const cli = (...args) =>
  promisify(execFile)(process.execPath, ["pdrop.mjs", ...args], {
    env: sessionEnv,
    timeout: 25000,
  });
before(async () => {
  const server = createServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  await new Promise((resolve) => server.close(resolve));
  origin = "http://127.0.0.1:" + port;
  const { outputFiles } = await build({
    entryPoints: ["src/worker.mjs"],
    bundle: true,
    format: "esm",
    external: ["cloudflare:workers"],
    write: false,
  });
  mf = new Miniflare(
    convertV4MiniflareOptions({
      port,
      host: "127.0.0.1",
      workers: [
        {
          name: "pdrop",
          modules: true,
          script: outputFiles[0].text,
          compatibilityDate: "2026-10-01",
          bindings: {
            ORIGIN: origin,
            ISSUER: issuer,
            AUDIENCE: audience,
            OWNER_EMAIL: email,
          },
          durableObjects: {
            REGISTRY: { className: "Registry", useSQLite: true },
          },
          r2Buckets: ["FILES"],
          outboundService: async (req) => {
            assert.equal(req.url, issuer + "/cdn-cgi/access/certs");
            return MFResponse.json({
              keys: [
                { ...(await exportJWK(publicKey)), kid: "test", alg: "RS256" },
              ],
            });
          },
        },
      ],
    }),
  );
  await mf.ready;
});
after(async () => {
  await mf?.dispose();
  await rm(tmp, { recursive: true, force: true });
});
const token = () => "pd_" + randomBytes(32).toString("base64url");
const api = (key, path, opts = {}) =>
  fetch(origin + path, {
    ...opts,
    headers: { Authorization: "Bearer " + key, ...opts.headers },
  });
const auth = (path, fields, credential = jwt, from = origin) =>
  fetch(origin + "/auth/" + path, {
    headers: { "Cf-Access-Jwt-Assertion": credential, Origin: from },
    ...(fields ? { method: "POST", body: new URLSearchParams(fields) } : {}),
  });
async function enroll(name = "test") {
  const key = token();
  const start = await api(key, "/api/login?name=" + name, { method: "POST" });
  assert.equal(start.status, 200);
  const { code } = await start.json();
  assert.equal((await auth("approve", { code })).status, 200);
  return key;
}

test("only an Access login for the permitted mailbox and application can approve a device", async () => {
  assert.equal((await fetch(origin + "/auth/")).status, 403);
  assert.equal(
    (await auth("", null, await sign("other@example.org"))).status,
    403,
  );
  assert.equal(
    (await auth("", null, await sign(email, "different"))).status,
    403,
  );
  assert.equal((await auth("", null, jwt + "invalid")).status, 403);
  assert.equal(
    (await fetch(origin + "/api/files", { method: "POST", body: "hi" })).status,
    401,
  );
  const key = token();
  const { code } = await (
    await api(key, "/api/login?name=laptop", { method: "POST" })
  ).json();
  assert.equal((await api(key, "/api/me")).status, 401);
  assert.equal(
    (await auth("approve", { code }, jwt, "https://other.example")).status,
    403,
  );
  assert.match(await (await auth("?code=" + code)).text(), /laptop/);
  assert.equal((await auth("approve", { code })).status, 200);
  assert.equal((await auth("approve", { code })).status, 400);
  const me = await (await api(key, "/api/me")).json();
  assert.equal(me.name, "laptop");
  assert.equal(me.digest, undefined);
  assert.equal((await auth("revoke", { id: me.id })).status, 200);
  assert.equal((await api(key, "/api/me")).status, 401);
});

test("file URLs are unlisted, serve byte ranges, and can only be deleted by the uploader", async () => {
  const key = await enroll(),
    other = await enroll();
  const upload = async (type) =>
    api(key, "/api/files?type=" + type, { method: "POST", body: "0123456789" });
  assert.equal((await upload("html")).status, 415);
  const result = await upload("mp4");
  assert.equal(result.status, 200);
  const { url } = await result.json();
  assert.match(url, /\/f\/[\w-]{32}\.mp4$/);
  assert.notEqual((await (await upload("mp4")).json()).url, url);
  assert.equal((await fetch(origin + "/f/")).status, 404);
  for (const [range, data] of [
    ["bytes=3-5", "345"],
    ["bytes=-2", "89"],
    ["bytes=7-", "789"],
  ]) {
    const part = await fetch(url, { headers: { range } });
    assert.equal(part.status, 206);
    assert.equal(part.headers.get("content-type"), "video/mp4");
    assert.equal(await part.text(), data);
  }
  assert.equal(
    (await fetch(url, { headers: { range: "bytes=99-" } })).status,
    416,
  );
  assert.equal(
    (await api(other, new URL(url).pathname, { method: "DELETE" })).status,
    404,
  );
  assert.equal(await (await fetch(url)).text(), "0123456789");
  assert.equal(
    (await api(key, new URL(url).pathname, { method: "DELETE" })).status,
    200,
  );
  assert.equal((await fetch(url)).status, 404);
});

test("expired files cannot be read even before scheduled cleanup", async () => {
  const bucket = await mf.getR2Bucket("FILES");
  const key = "x".repeat(32) + ".png";
  await bucket.put(key, "expired", { customMetadata: { expires: "1" } });
  assert.equal((await fetch(origin + "/f/" + key)).status, 404);
});

test("real CLI signs in, uploads, verifies, formats and revokes", async () => {
  const login = cli(
    "login",
    origin,
    "--name",
    "test-client",
    "--no-browser",
    "--file",
  );
  const url = await new Promise((resolve, reject) => {
    login.catch(reject);
    login.child.stderr.on("data", (chunk) => {
      const match = chunk.toString().match(/\/auth\/\?code=(\w+)/);
      if (match) resolve(match[1]);
    });
  });
  assert.equal((await auth("approve", { code: url })).status, 200);
  assert.match((await login).stdout, /Authorized test-client/);
  assert.equal(
    (await stat(join(tmp, "pdrop/session.json"))).mode & 0o777,
    0o600,
  );
  assert.match((await cli("devices")).stdout, /test-client/);
  const file = join(tmp, "sample.png");
  await writeFile(
    file,
    Buffer.from(
      "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
      "base64",
    ),
  );
  const uploaded = (await cli("upload", file, file, "--expires", "7d")).stdout
    .trim()
    .split("\n");
  assert.equal(uploaded.length, 2);
  assert.deepEqual(
    Buffer.from(await (await fetch(uploaded[0])).arrayBuffer()),
    await readFile(file),
  );
  assert.match((await cli("compare", file, file)).stdout, /Before \| After/);
  await cli("delete", uploaded[0]);
  assert.equal((await fetch(uploaded[0])).status, 404);
  await assert.rejects(cli("upload", file, "--expires", "0d"));
  await cli("logout");
  await assert.rejects(cli("whoami"));
});

test(
  "clip and comparison generate a GIF and muted MP4",
  { skip: !!spawnSync("ffmpeg", ["-version"]).error },
  async () => {
    const key = await enroll();
    await mkdir(join(tmp, "pdrop"), { recursive: true });
    await writeFile(
      join(tmp, "pdrop/session.json"),
      JSON.stringify({ origin, token: key }),
      { mode: 0o600 },
    );
    const file = join(tmp, "example.mp4");
    const clip = spawnSync("ffmpeg", [
      "-v",
      "error",
      "-f",
      "lavfi",
      "-i",
      "testsrc2=size=120x160:rate=10",
      "-t",
      "0.5",
      "-c:v",
      "libx264",
      file,
    ]);
    assert.equal(clip.status, 0, clip.stderr.toString());
    for (const args of [
      ["video", file],
      ["compare", file, file],
    ]) {
      const { stdout } = await cli(...args, "--json");
      const [gif, mp4] = JSON.parse(stdout);
      assert.equal(gif.contentType, "image/gif");
      assert.equal(mp4.contentType, "video/mp4");
      assert.ok(gif.size > 100 && mp4.size > 100);
    }
  },
);

test("browser forms authorize and revoke the same device", async (t) => {
  const { chromium } = await import("playwright-core");
  const { existsSync } = await import("node:fs");
  const executablePath = [
    process.env.PDROP_CHROME,
    chromium.executablePath(),
    "/usr/bin/google-chrome",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  ].find((path) => path && existsSync(path));
  if (!executablePath)
    return t.skip("Set PDROP_CHROME to a Chrome or Chromium executable.");
  const browser = await chromium.launch({ executablePath });
  t.after(() => browser.close());
  const page = await browser.newPage({
    extraHTTPHeaders: { "Cf-Access-Jwt-Assertion": jwt },
  });
  const key = token();
  const { code } = await (
    await api(key, "/api/login?name=browser-test", { method: "POST" })
  ).json();

  async function submit(label) {
    const [response] = await Promise.all([
      page.waitForResponse((r) => r.request().method() === "POST"),
      page.getByRole("button", { name: label }).click(),
    ]);
    assert.equal(response.status(), 200);
    assert.equal(await response.request().headerValue("origin"), origin);
  }

  await page.goto(origin + "/auth/?code=" + code);
  await submit("Authorize device");
  const me = await api(key, "/api/me");
  assert.equal(me.status, 200);
  const { id } = await me.json();
  await page.goto(origin + "/auth/revoke?id=" + id);
  await submit("Revoke device");
  assert.equal((await api(key, "/api/me")).status, 401);
});
