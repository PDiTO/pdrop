# pdrop

Publish a screenshot or recording from the terminal and get a link you can use in a pull request. Run the service in your own Cloudflare account. The CLI needs Node.js 22.19 or newer. Video processing uses local FFmpeg.

## Use it

Download and extract `pdrop.tar.gz` from [Releases](https://github.com/PDiTO/pdrop/releases), or run `./pdrop.mjs` from a checkout. Sign in to your deployment once on each device.

```sh
pdrop login https://files.example.com
pdrop whoami
pdrop upload screenshot.png
pdrop compare before.png after.png
pdrop video interaction.mp4
pdrop compare before.mp4 after.mp4
pdrop upload --expires 7d report.pdf
pdrop devices
pdrop revoke laptop
pdrop delete https://files.example.com/f/REPLACE_WITH_YOUR_FILE.png
pdrop logout
```

For a remote machine, use `pdrop login --no-browser https://files.example.com --name server` and open the printed URL on a trusted device. Cloudflare Access sends a PIN to the configured owner's inbox. Enter it on the Cloudflare page. Confirm that the device and code match the terminal before you approve. A device code expires after ten minutes. You can also visit `/auth/` and enter the code manually. Device management is available at `/auth/devices`.

**Anyone who has a file link can read it**, including people outside a private repository. Inspect files for personal data, credentials, audio and metadata before uploading. Never use pdrop links for secrets. Deletion and expiry stop reads at the service. Recipients and proxies can retain copies.

- `upload` preserves the original bytes. It prints one verified URL per file in order, suitable for tools that accept an upload command. Use `--markdown` for links and embeds or `--json` for structured output.
- `compare` prints a before/after Markdown table for images. For two videos it places before on the left and after on the right, ending at the shorter clip. `video` and video comparisons produce a looping GIF preview of up to 12 seconds and a link to a muted MP4.
- The limit is 100 MB per published file. PNG, JPEG, GIF, WebP, MP4, MOV, WebM, PDF, TXT, Markdown and JSON are accepted. Names are replaced by 192 random bits and a file extension. Links last until deleted unless you choose `--expires 1d` through `365d`.
- The uploading credential can delete its own files. Logout revokes the device. Revocation leaves files in place. Use the R2 dashboard to remove uploads after losing the original credential.

## Deploy

Use an active Cloudflare zone, an unused hostname in that zone, R2 Standard storage and Cloudflare Zero Trust. Open Workers & Pages once to initialize the account's workers.dev subdomain, enable R2 and select a Zero Trust plan in the dashboard if prompted. Workers Free supports SQLite-backed Durable Objects. Review [Workers](https://developers.cloudflare.com/workers/platform/pricing/), [Durable Objects](https://developers.cloudflare.com/durable-objects/platform/pricing/) and [R2](https://developers.cloudflare.com/r2/pricing/) usage limits before publishing.

1. Create a temporary Cloudflare API token scoped to the account and zone. Grant account edit for Workers Scripts, Workers R2 Storage, Access Apps and Policies, and Access Organizations, Identity Providers and Groups. Grant Account Settings read. Grant Zone read, DNS edit and Workers Routes edit for the selected zone.
2. Install the pinned dependencies. Run the checks before supplying the token. Keep the token out of shell history, source control and CLI arguments.

```bash
npm ci
npm test
npm run build
export PDROP_ZONE=example.com PDROP_HOST=files.example.com
export PDROP_OWNER=owner@example.com
read -rsp 'Cloudflare API token ' CLOUDFLARE_API_TOKEN
export CLOUDFLARE_API_TOKEN
npm run deploy -- --check
npm run deploy
unset CLOUDFLARE_API_TOKEN
```

3. Sign in with the CLI after the custom hostname certificate is ready. Revoke the deployment token in Cloudflare. The Worker runs without that token.

The preflight checks for conflicts without modifying Cloudflare. Deployment creates a private `pdrop-files` bucket, the `pdrop` Worker and its custom domain, a device registry and a Cloudflare Access application protecting `/auth`. It reuses or creates an Access organization and email PIN provider. On accounts with existing Access applications, check the effect of enabling an additional identity provider before deploying. The Worker checks the signed Access token, issuer, audience, expiry and owner email before allowing approval or revocation.

Keep the ignored `.local/deployment.json` private and backed up. It identifies the resources this checkout may update. Repeat deployments use the same checkout, settings and owner. The script refuses unrelated Workers, buckets and existing DNS records. Leave the bucket private with no public domains. The Worker serves only exact file links and supports byte ranges for video. It enforces expiry on reads and schedules R2 deletion.

## Credentials

The CLI generates a random 256-bit device credential locally. The service persists its SHA-256 digest, device label, creation time and last use. Each device has independent permissions. No Google OAuth client or Cloudflare administrator token is needed for everyday use.

On macOS the CLI uses Keychain. In a headless SSH session where Keychain is locked, you can opt into a private file with `pdrop login --file`. On Linux it uses Secret Service when a session bus and `secret-tool` are available. On a headless host without a credential store, the session is a mode-0600 file under `$XDG_CONFIG_HOME/pdrop` or `~/.config/pdrop`. Processes running as the same user can use the CLI. Set `PDROP_URL` for a default service on first login.

## Development

`npm test` runs the Worker in Miniflare with a local signing key, simulated Access identity, real CLI subprocesses and local R2 storage. The clip test runs when FFmpeg is available. The browser test submits both device forms in Chrome or Chromium. Set `PDROP_CHROME` to the browser executable if it is outside the default locations. `npm run build` bundles the Worker without publishing. `npm run pack:cli` builds the portable CLI archive in `dist/`.
