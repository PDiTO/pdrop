import { readFile, mkdir, writeFile, rm } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";

const env = process.env;
const token = env.CLOUDFLARE_API_TOKEN;
const host = env.PDROP_HOST?.toLowerCase();
const zone = env.PDROP_ZONE?.toLowerCase();
const email = env.PDROP_OWNER?.toLowerCase();
const config = JSON.parse(await readFile("wrangler.jsonc", "utf8"));
const bucket = config.r2_buckets[0].bucket_name;
const service = config.name;
const dry = process.argv.includes("--check");
const local = ".local/deployment.json";

async function api(path, body, allowMissing = false) {
  const res = await fetch("https://api.cloudflare.com/client/v4" + path, {
    method: body ? "POST" : "GET",
    headers: {
      Authorization: "Bearer " + token,
      "Content-Type": "application/json",
    },
    body: body ? JSON.stringify(body) : undefined,
    redirect: "error",
    signal: AbortSignal.timeout(30000),
  });
  const json = await res.json();
  if (allowMissing && res.status === 404) return null;
  if (
    allowMissing &&
    path.endsWith("/access/organizations") &&
    json.errors?.some((error) => error.code === 9999)
  )
    return null;
  if (!res.ok || !json.success) {
    const codes = json.errors?.map((e) => e.code).join(", ");
    throw new Error(
      `Cloudflare ${path.split("?")[0].replace(/[0-9a-f]{32}/g, "…")} returned ${res.status} (${codes}). Check the token scope and that the service is enabled.`,
    );
  }
  return json.result;
}

async function deploy() {
  if (
    !token ||
    !zone ||
    !host?.endsWith("." + zone) ||
    !/^([a-z0-9-]+\.)+[a-z0-9-]+$/.test(host) ||
    !email?.match(/^[^\s@]+@[^\s@]+$/)
  )
    throw new Error(
      "Set CLOUDFLARE_API_TOKEN, PDROP_OWNER, PDROP_ZONE and PDROP_HOST.",
    );

  const zones = await api("/zones?name=" + encodeURIComponent(zone));
  if (zones.length !== 1 || zones[0].status !== "active")
    throw new Error("A single active zone is required.");
  const account = zones[0].account.id,
    base = "/accounts/" + account;
  const authDomain = host + "/auth";
  const [records, domains, scripts, existingBucket, workersDomain, org] =
    await Promise.all([
      api(`/zones/${zones[0].id}/dns_records?name=${host}`),
      api(base + "/workers/domains?hostname=" + host),
      api(base + "/workers/scripts"),
      api(base + "/r2/buckets/" + bucket, undefined, true),
      api(base + "/workers/subdomain", undefined, true),
      api(base + "/access/organizations", undefined, true),
    ]);
  if (!workersDomain?.subdomain)
    throw new Error(
      "Open Workers & Pages in the Cloudflare dashboard to initialize the account's workers.dev subdomain, then retry. The pdrop Worker itself keeps workers.dev disabled.",
    );
  const apps = org?.auth_domain
    ? await api(base + "/access/apps?per_page=100")
    : [];
  const domain = domains.find((item) => item.hostname === host);
  const app = apps.find((item) => item.domain === authDomain);
  const script = scripts.find((item) => item.id === service);
  let state = { host, account, bucket, service };
  try {
    const saved = JSON.parse(await readFile(local, "utf8"));
    if (Object.keys(state).some((k) => saved[k] !== state[k]))
      throw new Error("This checkout is linked to a different deployment.");
    state = saved;
  } catch (err) {
    if (err.code !== "ENOENT") throw err;
  }
  if ((domain && domain.service !== service) || (!domain && records.length))
    throw new Error("Hostname is already in use.");
  if (script && !state.worker)
    throw new Error("Refusing to replace an existing Worker.");
  if (app && state.app !== app.id)
    throw new Error("Another Access application is using the login path.");
  if (app && state.owner !== email)
    throw new Error(
      "Update the Access policy and deployment state explicitly to change owner.",
    );
  if (existingBucket) {
    if (!state.bucketCreated)
      throw new Error("Refusing to use an existing R2 bucket.");
    const [managed, custom] = await Promise.all(
      ["managed", "custom"].map((kind) =>
        api(base + "/r2/buckets/" + bucket + "/domains/" + kind),
      ),
    );
    if (managed.enabled || custom.domains?.length)
      throw new Error("Disable public bucket access first.");
  }
  if (dry) {
    if (org?.auth_domain) await api(base + "/access/identity_providers");
    console.log("Cloudflare preflight passed. Nothing changed.");
    return;
  }
  await mkdir(".local", { recursive: true, mode: 0o700 });
  const save = () =>
    writeFile(local, JSON.stringify(state, null, 2), { mode: 0o600 });
  const organization = org?.auth_domain
    ? org
    : await api(base + "/access/organizations", {
        name: "pdrop",
        auth_domain:
          "pdrop-" + crypto.randomUUID().slice(0, 12) + ".cloudflareaccess.com",
      });
  if (!organization.auth_domain?.endsWith(".cloudflareaccess.com"))
    throw new Error("Finish Cloudflare Zero Trust setup and retry.");
  const ids = await api(base + "/access/identity_providers");
  const provider =
    ids.find((x) => x.type === "onetimepin") ??
    (await api(base + "/access/identity_providers", {
      name: "pdrop email code",
      type: "onetimepin",
      config: {},
    }));
  const application =
    app ??
    (await api(base + "/access/apps", {
      name: "pdrop devices",
      type: "self_hosted",
      domain: authDomain,
      session_duration: "15m",
      allowed_idps: [provider.id],
      app_launcher_visible: false,
      policies: [
        {
          name: "pdrop owner",
          precedence: 1,
          decision: "allow",
          include: [{ email: { email } }],
        },
      ],
    }));
  state.app = application.id;
  state.owner = email;
  await save();
  if (!application.aud)
    throw new Error("The Access application needs an audience.");
  if (!existingBucket) {
    await api(base + "/r2/buckets", { name: bucket, storageClass: "Standard" });
    state.bucketCreated = true;
    await save();
  }
  const deployConfig = {
    ...config,
    main: resolve(config.main),
    account_id: account,
    routes: [{ pattern: host, custom_domain: true }],
    vars: {
      OWNER_EMAIL: email,
      ISSUER: "https://" + organization.auth_domain,
      AUDIENCE: application.aud,
      ORIGIN: "https://" + host,
    },
  };
  const file = ".local/worker.json";
  await writeFile(file, JSON.stringify(deployConfig), { mode: 0o600 });
  try {
    const { PDROP_OWNER, ...clean } = env;
    const result = spawnSync(
      "node_modules/.bin/wrangler",
      ["deploy", "--config", file],
      {
        encoding: "utf8",
        env: {
          ...clean,
          CLOUDFLARE_ACCOUNT_ID: account,
          WRANGLER_SEND_METRICS: "false",
        },
      },
    );
    if (result.status !== 0) {
      const log = ".local/deploy.log";
      await writeFile(log, (result.stdout ?? "") + (result.stderr ?? ""), {
        mode: 0o600,
      });
      throw new Error(
        "Wrangler deployment failed. Inspect .local/deploy.log locally.",
      );
    }
    state.worker = true;
    await save();
    console.log(
      `Published https://${host}. Run pdrop login https://${host} to authorize a device.`,
    );
  } finally {
    await rm(file, { force: true });
  }
}
deploy().catch((err) => {
  console.error(err.message);
  process.exitCode = 1;
});
