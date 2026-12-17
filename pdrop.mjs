#!/usr/bin/env node
import { parseArgs } from "node:util";
import { spawnSync, spawn } from "node:child_process";
import { createReadStream } from "node:fs";
import {
  mkdir,
  readFile,
  writeFile,
  rename,
  rm,
  stat,
  mkdtemp,
} from "node:fs/promises";
import { homedir, hostname, tmpdir } from "node:os";
import { join, extname } from "node:path";
import { randomBytes } from "node:crypto";
import { setTimeout as wait } from "node:timers/promises";

const version = "0.1.1";
const help = `pdrop · share files by link

  pdrop login [https://files.example.com] [--name laptop] [--no-browser] [--file]
  pdrop whoami | devices | revoke <device name or ID> | logout
  pdrop upload <files...> [--markdown | --json] [--expires 7d]
  pdrop compare <before> <after>     Two images or two short clips
  pdrop video <clip>                Inline GIF preview and MP4 link
  pdrop delete <url>

Anyone with a link can read the file. Review content before publishing.
Use login --file to keep the credential in a mode-0600 file on a headless machine.
Use --expires 1d to 365d for temporary links. Default links do not expire.
Set PDROP_URL on first login or pass the service origin as an argument.`;
const dir = join(
  process.env.XDG_CONFIG_HOME || join(homedir(), ".config"),
  "pdrop",
);
const config = join(dir, "session.json");
const options = {
  version: { type: "boolean" },
  name: { type: "string" },
  file: { type: "boolean" },
  "no-browser": { type: "boolean" },
  markdown: { short: "m", type: "boolean" },
  json: { type: "boolean" },
  expires: { type: "string" },
  help: { type: "boolean", short: "h" },
};

function originOf(value) {
  if (!value)
    throw new Error(
      "Provide the service address with pdrop login https://files.example.com",
    );
  const u = new URL(value);
  if (
    (u.protocol !== "https:" &&
      !(
        u.protocol === "http:" &&
        ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname)
      )) ||
    u.username ||
    u.password ||
    u.pathname !== "/" ||
    u.search ||
    u.hash
  )
    throw new Error("Expected an HTTPS origin without a path.");
  return u.origin;
}
function storeCmd(store, action, account, token) {
  const mac = store === "keychain";
  const cmds = mac
    ? {
        read: ["find-generic-password", "-s", "pdrop", "-a", account, "-w"],
        save: ["-i"],
        remove: ["delete-generic-password", "-s", "pdrop", "-a", account],
      }
    : {
        read: ["lookup", "service", "pdrop", "id", account],
        save: ["store", "--label=pdrop", "service", "pdrop", "id", account],
        remove: ["clear", "service", "pdrop", "id", account],
      };
  if (!/^[a-f0-9]{32}$/.test(account)) throw new Error("Invalid credential ID");
  const input =
    action === "save"
      ? mac
        ? `add-generic-password -U -s pdrop -a ${account} -w ${token}\n`
        : token
      : undefined;
  const result = spawnSync(
    mac ? "/usr/bin/security" : "secret-tool",
    cmds[action],
    { encoding: "utf8", input, timeout: 30000 },
  );
  if (mac && result.status === 36)
    throw new Error(
      "Keychain interaction is unavailable. Sign in at the Mac or use pdrop login --file on a trusted headless host.",
    );
  if (result.status !== 0)
    throw new Error(`Could not ${action} the pdrop credential in ${store}.`);
  return result.stdout.trim();
}
async function readConfig() {
  try {
    return JSON.parse(await readFile(config, "utf8"));
  } catch (err) {
    if (err.code === "ENOENT") return {};
    throw err;
  }
}
async function save(session) {
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const tmp = join(dir, randomBytes(16).toString("hex"));
  await writeFile(tmp, JSON.stringify(session), { mode: 0o600, flag: "wx" });
  await rename(tmp, config);
}
async function remember(origin, token, useFile) {
  const account = randomBytes(16).toString("hex");
  const store = useFile
    ? "file"
    : process.platform === "darwin"
      ? "keychain"
      : process.env.DBUS_SESSION_BUS_ADDRESS &&
          spawnSync("secret-tool", ["--help"]).error === undefined
        ? "secret-service"
        : "file";
  if (store === "file") {
    console.error("Using a private (0600) session file.");
    await save({ origin, token });
  } else {
    storeCmd(store, "save", account, token);
    await save({ origin, store, account });
  }
}

function client(origin, token) {
  if (!/^pd_[\w-]{43}$/.test(token ?? ""))
    throw new Error("Run pdrop login first.");
  return async (path, init = {}, allow401 = false) => {
    const response = await fetch(origin + path, {
      ...init,
      headers: { ...init.headers, authorization: "Bearer " + token },
      redirect: "error",
      signal: AbortSignal.timeout(init.body ? 300000 : 20000),
    });
    if (allow401 && response.status === 401) return null;
    const result = await response.json().catch(() => null);
    if (!response.ok || !result)
      throw new Error(
        result?.error ??
          `Service returned HTTP ${response.status}. Check the service address and Access policy.`,
      );
    return result;
  };
}
function openBrowser(url, flags) {
  console.error(url);
  if (flags["no-browser"] || process.env.SSH_CONNECTION || process.env.CI)
    return;
  if (
    process.platform !== "darwin" &&
    !process.env.DISPLAY &&
    !process.env.WAYLAND_DISPLAY
  )
    return;
  const child = spawn(
    process.platform === "darwin" ? "open" : "xdg-open",
    [url],
    { stdio: "ignore" },
  );
  child.on("error", () => console.error("Open the URL above in a browser."));
  child.unref();
}
async function login(origin, flags, previous) {
  if (previous.token || previous.store) {
    const oldToken =
      previous.token ?? storeCmd(previous.store, "read", previous.account);
    if (await client(originOf(previous.origin), oldToken)("/api/me", {}, true))
      throw new Error("Already signed in. Run pdrop logout before switching.");
    if (previous.store) storeCmd(previous.store, "remove", previous.account);
    await save({ origin: previous.origin });
  }
  const token = "pd_" + randomBytes(32).toString("base64url");
  const api = client(origin, token);
  const name =
    flags.name ??
    hostname()
      .replace(/[^\w.-]/g, "-")
      .slice(0, 64);
  const { code } = await api("/api/login?name=" + encodeURIComponent(name), {
    method: "POST",
  });
  console.error(
    `Confirm the code ${code.slice(0, 5)}-${code.slice(5)} for ${name} in your browser within 10 minutes.`,
  );
  openBrowser(origin + "/auth/?code=" + code, flags);
  const end = Date.now() + 600000;
  while (Date.now() < end) {
    const device = await api("/api/me", {}, true);
    if (device) {
      try {
        await remember(origin, token, flags.file);
      } catch (err) {
        await api("/api/logout", { method: "POST" }).catch(() => {});
        throw err;
      }
      console.log(`Authorized ${device.name} on ${origin}`);
      return;
    }
    await wait(3000);
  }
  throw new Error("Sign-in expired. Run pdrop login again.");
}

const imageTypes = ["png", "jpg", "gif", "webp"];
const clipTypes = ["mp4", "mov", "webm"];
const extension = (file) =>
  extname(file)
    .toLowerCase()
    .slice(1)
    .replace(/^jpeg$/, "jpg");

async function inspect(file) {
  const type = extension(file);
  if (![...imageTypes, ...clipTypes, "txt", "md", "pdf", "json"].includes(type))
    throw new Error("Unsupported file type: " + type);
  const info = await stat(file);
  if (!info.isFile() || info.size === 0 || info.size > 100_000_000)
    throw new Error("Expected a nonempty file of at most 100 MB.");
  return { file, type, size: info.size };
}
function ffmpeg(args) {
  const run = spawnSync(
    "ffmpeg",
    ["-nostdin", "-loglevel", "error", "-y", ...args],
    { stdio: ["ignore", "ignore", "inherit"], timeout: 180000 },
  );
  if (run.status !== 0)
    throw new Error("Video processing requires FFmpeg and a readable video.");
}
function renderClips(files, dir) {
  const movie = join(dir, "clip.mp4"),
    preview = join(dir, "preview.gif");
  const encoders =
    spawnSync("ffmpeg", ["-hide_banner", "-encoders"], { encoding: "utf8" })
      .stdout ?? "";
  const encoder = encoders.includes("libx264 ")
    ? "libx264"
    : "h264_videotoolbox";
  const input = files.flatMap((file) => [
    "-protocol_whitelist",
    "file,pipe",
    "-i",
    file,
  ]);
  const layout =
    files.length === 1
      ? ["-map", "0:v:0", "-vf", "scale=trunc(iw/2)*2:trunc(ih/2)*2"]
      : [
          "-filter_complex",
          "[0:v]scale=-2:720,setsar=1,setpts=PTS-STARTPTS[a];[1:v]scale=-2:720,setsar=1,setpts=PTS-STARTPTS[b];[a][b]hstack=inputs=2:shortest=1[v]",
          "-map",
          "[v]",
        ];
  ffmpeg([
    ...input,
    ...layout,
    "-an",
    "-sn",
    "-dn",
    "-map_metadata",
    "-1",
    "-c:v",
    encoder,
    "-pix_fmt",
    "yuv420p",
    "-movflags",
    "+faststart",
    movie,
  ]);
  ffmpeg([
    "-i",
    movie,
    "-t",
    "12",
    "-filter_complex",
    "fps=10,scale='min(640,iw)':-2:flags=lanczos,split[x][y];[x]palettegen[p];[y][p]paletteuse",
    "-loop",
    "0",
    preview,
  ]);
  return [preview, movie];
}

async function publish(command, files, flags, origin, api) {
  if (
    (command === "compare" && files.length !== 2) ||
    (command === "video" && files.length !== 1) ||
    !files.length
  )
    throw new Error(help);
  if (
    flags.expires !== undefined &&
    (!/^[1-9]\d{0,2}d$/.test(flags.expires) || parseInt(flags.expires) > 365)
  )
    throw new Error("Use --expires 1d through 365d.");
  const days = flags.expires ? parseInt(flags.expires) : 0;
  const images = files.every((f) => imageTypes.includes(extension(f)));
  const video = command === "video" || (command === "compare" && !images);
  if (video && !files.every((f) => clipTypes.includes(extension(f))))
    throw new Error("Use two images or two video clips for comparison.");
  const temp = video ? await mkdtemp(join(tmpdir(), "pdrop-")) : null;
  const results = [];
  try {
    const entries = await Promise.all(
      (video ? renderClips(files, temp) : files).map(inspect),
    );
    for (const { file, type, size } of entries) {
      const result = await api(`/api/files?type=${type}&days=${days}`, {
        method: "POST",
        headers: { "Content-Length": String(size) },
        body: createReadStream(file),
        duplex: "half",
      });
      const link = new URL(result.url);
      if (
        link.origin !== origin ||
        link.username ||
        link.password ||
        !/^\/f\/[\w-]{32}\.[a-z0-9]+$/.test(link.pathname)
      )
        throw new Error("Unexpected download address.");
      results.push(result);
      const check = await fetch(link, {
        method: "HEAD",
        redirect: "error",
        signal: AbortSignal.timeout(15000),
      });
      if (
        !check.ok ||
        Number(check.headers.get("content-length")) !== size ||
        check.headers.get("content-type") !== result.contentType
      )
        throw new Error("Published link failed verification.");
    }
    const [a, b] = results;
    if (flags.json) console.log(JSON.stringify(results));
    else if (video) {
      const label =
        command === "compare" ? "Before (left) and after (right)" : "Preview";
      console.log(`![${label}](${a.url})\n\n[Watch MP4](${b.url})`);
    } else if (command === "compare")
      console.log(
        `| Before | After |\n| --- | --- |\n| ![Before](${a.url}) | ![After](${b.url}) |`,
      );
    else
      for (const item of results)
        console.log(
          flags.markdown
            ? `${item.contentType.startsWith("image/") ? "!" : ""}[${item.contentType.split(";")[0]}](${item.url})`
            : item.url,
        );
  } catch (err) {
    for (const item of results) {
      try {
        await api(new URL(item.url).pathname, { method: "DELETE" });
      } catch {
        console.error("Cleanup failed. Check " + item.url);
      }
    }
    throw err;
  } finally {
    if (temp) await rm(temp, { recursive: true, force: true });
  }
}

async function main() {
  const {
    values: flags,
    positionals: [command, ...args],
  } = parseArgs({ options, allowPositionals: true });
  if (flags.version) return console.log(version);
  if (!command || flags.help || command === "help") return console.log(help);
  const previous = await readConfig();
  if (command === "login")
    return login(
      originOf(args[0] ?? process.env.PDROP_URL ?? previous.origin),
      flags,
      previous,
    );
  if (!previous.origin) throw new Error("Run pdrop login first.");
  const origin = originOf(previous.origin);
  const token =
    previous.token ??
    (previous.store && storeCmd(previous.store, "read", previous.account));
  const api = client(origin, token);
  if (command === "logout") {
    await api("/api/logout", { method: "POST" }, true);
    if (previous.store) storeCmd(previous.store, "remove", previous.account);
    await save({ origin });
    return console.log("Signed out.");
  }
  if (command === "whoami") {
    const device = await api("/api/me");
    return console.log(
      flags.json
        ? JSON.stringify({ ...device, origin })
        : `${device.name} on ${origin} (${device.id})`,
    );
  }
  if (command === "devices" || command === "revoke") {
    const devices = await api("/api/devices");
    if (command === "devices") {
      if (flags.json) console.log(JSON.stringify(devices));
      else
        console.table(
          devices.map((d) => ({
            ...d,
            created: new Date(d.created).toISOString(),
            used: new Date(d.used).toISOString(),
          })),
        );
      return;
    }
    const matches = devices.filter(
      (d) => d.id === args[0] || d.name === args[0],
    );
    if (matches.length !== 1)
      throw new Error("Select a unique device ID from pdrop devices.");
    console.error("Confirm revocation in the browser.");
    return openBrowser(origin + "/auth/revoke?id=" + matches[0].id, flags);
  }
  if (command === "delete") {
    const link = new URL(args[0]);
    if (
      link.origin !== origin ||
      !/^\/f\/[\w-]{32}\.[a-z0-9]+$/.test(link.pathname)
    )
      throw new Error("Expected a file URL from this service.");
    await api(link.pathname, { method: "DELETE" });
    return console.log("Deleted.");
  }
  if (["upload", "compare", "video"].includes(command))
    return publish(command, args, flags, origin, api);
  throw new Error(help);
}
main().catch((err) => {
  const detail = err.cause?.code;
  console.error(
    detail
      ? `${err.message} (${detail}). Check the service hostname and network.`
      : err.message,
  );
  process.exitCode = 1;
});
