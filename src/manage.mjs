function page(title, body, status = 200) {
  return new Response(
    `<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title} · pdrop</title>
<style>
*{box-sizing:border-box}body{background:#f3f5f7;color:#172735;font:16px/1.5 system-ui;margin:0}
main{margin:clamp(2rem,12vh,9rem) auto 2rem;max-width:30rem;padding:1.5rem}
article{background:white;border:1px solid #dce1e6;border-radius:18px;box-shadow:0 8px 32px #15243408;padding:1.6rem}
header{display:flex;gap:.55rem;align-items:center;margin-bottom:1.3rem;font-size:1.15rem;font-weight:700;letter-spacing:-.04em}
svg{background:#254cef;border-radius:9px;padding:5px;color:white}
h1{font-size:1.45rem;line-height:1.2;margin:0 0 1rem;letter-spacing:-.03em}
p,small{color:#465669;overflow-wrap:anywhere}input,code,button{display:block;width:100%;padding:.8rem 1rem;border-radius:10px;font:inherit}
input,code{margin:.5rem 0 1rem;background:#f5f8ff;border:1px solid #d7e1fb;font:bold 1.4rem monospace;letter-spacing:.08em;text-align:center}
button{color:white;background:#254cef;cursor:pointer;font-weight:600;border:none}button:hover{filter:brightness(.89)}
button.danger{background:#ad2c34}a{color:#284ccc;text-decoration:none}footer{margin-top:1.3rem;text-align:center;font-size:.9rem}
</style>
<main><header><svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 15V3m-5 5 5-5 5 5M4 14v4a3 3 0 0 0 3 3h10a3 3 0 0 0 3-3v-4"/></svg>pdrop</header>
<article><h1>${title}</h1>${body}</article><footer><a href="/auth/">Connect a device</a> · <a href="/auth/devices">Manage devices</a></footer></main></html>`,
    {
      status,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Content-Security-Policy":
          "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        // no-referrer also turns the Origin of a form POST into "null". Keep the origin but omit the device code.
        "Referrer-Policy": "strict-origin",
        "X-Robots-Tag": "noindex",
      },
    },
  );
}

export async function manage(req, registry) {
  const url = new URL(req.url);
  const post = req.method === "POST";
  if (
    post &&
    (req.headers.get("Origin") !== url.origin ||
      Number(req.headers.get("Content-Length") ?? Infinity) > 512 ||
      !req.headers
        .get("Content-Type")
        ?.startsWith("application/x-www-form-urlencoded"))
  )
    return new Response(null, { status: 403 });
  if (!post && req.method !== "GET") return new Response(null, { status: 405 });
  const fields = post
    ? new URLSearchParams(await req.text())
    : url.searchParams;
  const code = (fields.get("code") ?? "").replace(/[- ]/g, "").toUpperCase();
  if (url.pathname === "/auth/devices" && !post) {
    const devices = await registry.list();
    return page(
      "Connected devices",
      devices
        .map(
          (d) =>
            `<p><strong>${d.name}</strong><br><small>Last used ${new Date(d.used).toUTCString()}</small><br><a href="/auth/revoke?id=${d.id}">Revoke access</a></p>`,
        )
        .join("") || "<p>No devices connected yet.</p>",
    );
  }
  if (url.pathname === "/auth/revoke") {
    const id = fields.get("id");
    const device = (await registry.list()).find((d) => d.id === id);
    if (!device)
      return page(
        "Device unavailable",
        "<p>Check your connected devices.</p>",
        404,
      );
    if (!post)
      return page(
        "Revoke access?",
        `<p><strong>${device.name}</strong> will lose access immediately. Existing links will keep working.</p><form method="post"><input type="hidden" name="id" value="${device.id}"><button class="danger">Revoke device</button></form>`,
      );
    await registry.revoke(id);
    return page("Access revoked", "<p>You can close this window.</p>");
  }
  if (!code && !post)
    return page(
      "Connect a device",
      `<form action="/auth/"><label>Enter the code from your terminal<input name="code" autocomplete="off" maxlength="12" placeholder="XXXXX-XXXXX" required></label><button>Continue</button></form>`,
    );
  const entry = /^[A-Z2-9]{10}$/.test(code) && (await registry.pending(code));
  if (!entry)
    return page(
      "Code unavailable",
      "<p>Run <b>pdrop login</b> again to get a new code.</p>",
      400,
    );
  if (!post)
    return page(
      "Connect this device?",
      `<p>Only approve if you started this login on <strong>${entry.name}</strong> and the terminal shows this same code.</p><code>${code.slice(0, 5)}-${code.slice(5)}</code><p>This allows the device to publish files accessible to anyone with the link, and delete its own uploads.</p><form method="post" action="/auth/approve"><input type="hidden" name="code" value="${code}"><button>Authorize device</button></form>`,
    );
  if (url.pathname !== "/auth/approve" || !(await registry.approve(code)))
    return page("Code expired", "<p>Start a new login.</p>", 400);
  return page(
    "Device connected",
    "<p>You can close this window and return to your terminal.</p>",
  );
}
