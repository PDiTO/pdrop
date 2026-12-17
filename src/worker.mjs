import { createRemoteJWKSet, jwtVerify } from "jose";
import { randomId } from "./registry.mjs";
import { manage } from "./manage.mjs";
export { Registry } from "./registry.mjs";

const types = {
  png: "image/png",
  jpg: "image/jpeg",
  webp: "image/webp",
  gif: "image/gif",
  mp4: "video/mp4",
  webm: "video/webm",
  mov: "video/quicktime",
  pdf: "application/pdf",
  txt: "text/plain; charset=utf-8",
  md: "text/plain; charset=utf-8",
  json: "application/json",
};
const filePath = /^\/f\/([A-Za-z0-9_-]{32}\.([a-z0-9]{2,4}))$/;
const noStore = { "Cache-Control": "private, no-store" };
const fail = (status, error) =>
  Response.json({ error }, { status, headers: noStore });
const missing = () => fail(404, "Not found");
const ok = (value) => Response.json(value, { headers: noStore });
let signingKeys;

async function owner(req, env) {
  const jwt = req.headers.get("Cf-Access-Jwt-Assertion");
  if (!jwt || !env.AUDIENCE || !env.OWNER_EMAIL || !env.ISSUER) return false;
  try {
    signingKeys ??= createRemoteJWKSet(
      new URL("/cdn-cgi/access/certs", env.ISSUER),
    );
    const { payload } = await jwtVerify(jwt, signingKeys, {
      issuer: env.ISSUER,
      audience: env.AUDIENCE,
      algorithms: ["RS256"],
      requiredClaims: ["exp", "email", "iat"],
    });
    return payload.email.toLowerCase() === env.OWNER_EMAIL.toLowerCase();
  } catch {
    return false;
  }
}

async function digest(req) {
  const token = /^Bearer (pd_[\w-]{43})$/.exec(
    req.headers.get("Authorization"),
  )?.[1];
  if (!token) return null;
  return btoa(
    String.fromCharCode(
      ...new Uint8Array(
        await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)),
      ),
    ),
  );
}

async function download(req, bucket, key, ext) {
  const info = await bucket.head(key);
  if (!info || Number(info.customMetadata?.expires) <= Date.now())
    return missing();
  const headers = new Headers({
    ...noStore,
    "Content-Type": types[ext],
    "Content-Length": String(info.size),
    "Accept-Ranges": "bytes",
    ETag: info.httpEtag,
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy":
      "default-src 'none'; media-src 'self'; img-src 'self'; sandbox",
    "X-Robots-Tag": "noindex, nofollow, noarchive",
    "Referrer-Policy": "no-referrer",
  });
  if (ext === "pdf") headers.set("Content-Disposition", "attachment");
  if (req.method === "HEAD") return new Response(null, { headers });
  const range = req.headers.get("Range");
  let options;
  if (range) {
    const parts = /^bytes=(\d*)-(\d*)$/.exec(range);
    const offset = parts?.[1]
      ? Number(parts[1])
      : Math.max(0, info.size - Number(parts?.[2]));
    const end =
      parts?.[1] && parts[2]
        ? Math.min(Number(parts[2]), info.size - 1)
        : info.size - 1;
    if (!parts || !Number.isSafeInteger(offset) || offset > end)
      return new Response(null, {
        status: 416,
        headers: { "Content-Range": `bytes */${info.size}` },
      });
    const length = end - offset + 1;
    options = { range: { offset, length } };
    headers.set("Content-Range", `bytes ${offset}-${end}/${info.size}`);
    headers.set("Content-Length", String(length));
  }
  const obj = await bucket.get(key, options);
  return obj
    ? new Response(obj.body, { headers, status: options ? 206 : 200 })
    : missing();
}

async function handle(req, env) {
  const url = new URL(req.url);
  if (!env.ORIGIN || url.origin !== env.ORIGIN) return missing();
  const path = url.pathname,
    method = req.method;
  const file = filePath.exec(path);
  if (
    file &&
    Object.hasOwn(types, file[2]) &&
    (method === "GET" || method === "HEAD")
  )
    return download(req, env.FILES, file[1], file[2]);

  const registry = env.REGISTRY.getByName("devices");
  if (path === "/auth" || path.startsWith("/auth/")) {
    if (!(await owner(req, env)))
      return fail(
        403,
        "Sign in with the configured Cloudflare Access identity.",
      );
    return manage(req, registry);
  }
  const hash = await digest(req);
  if (!hash)
    return path.startsWith("/api/") ? fail(401, "Run pdrop login.") : missing();
  if (path === "/api/login" && method === "POST") {
    const ip = req.headers.get("CF-Connecting-IP");
    if (ip && env.LOGINS && !(await env.LOGINS.limit({ key: ip })).success)
      return fail(429, "Too many login attempts");
    const name = url.searchParams.get("name");
    if (!/^[\w .-]{1,64}$/.test(name ?? "") || !name.trim())
      return fail(400, "Invalid device name");
    const challenge = await registry.start(hash, name);
    return challenge ? ok(challenge) : fail(429, "Too many pending logins");
  }

  const device = await registry.identify(hash);
  if (!device) return fail(401, "Device is not authorized. Run pdrop login.");
  if (path === "/api/me" && method === "GET") return ok(device);
  if (path === "/api/devices" && method === "GET")
    return ok(await registry.list());
  if (path === "/api/logout" && method === "POST")
    return ok({ revoked: await registry.revoke(device.id) });
  if (path === "/api/files" && method === "POST") {
    const size = Number(req.headers.get("content-length"));
    if (!req.body || !Number.isInteger(size) || size < 1 || size > 100_000_000)
      return fail(
        413,
        "Send a nonempty file up to 100 MB with a Content-Length.",
      );
    const ext = url.searchParams.get("type");
    if (!Object.hasOwn(types, ext)) return fail(415, "Unsupported file type");
    const days = Number(url.searchParams.get("days") ?? 0);
    if (!Number.isInteger(days) || days < 0 || days > 365)
      return fail(400, "Expiry must be 1–365 days");
    const key = `${randomId(24)}.${ext}`;
    const expires = days ? Date.now() + days * 86400000 : null;
    const customMetadata = { owner: device.id };
    if (expires) {
      customMetadata.expires = String(expires);
      await registry.schedule(key, expires);
    }
    const stored = await env.FILES.put(key, req.body, {
      httpMetadata: { contentType: types[ext] },
      customMetadata,
      onlyIf: { etagDoesNotMatch: "*" },
    });
    if (!stored) return fail(409, "Upload conflict");
    return ok({
      url: `${env.ORIGIN}/f/${key}`,
      size,
      expires,
      contentType: types[ext],
    });
  }
  if (file && method === "DELETE") {
    const info = await env.FILES.head(file[1]);
    if (!info || info.customMetadata?.owner !== device.id) return missing();
    await env.FILES.delete(file[1]);
    return ok({ deleted: true });
  }
  return missing();
}

export default {
  async fetch(req, env) {
    try {
      return await handle(req, env);
    } catch {
      return fail(500, "Pdrop could not complete this request.");
    }
  },
};
