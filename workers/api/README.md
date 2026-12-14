# Silicon Forge API (`api.siliconforge.net`)

Zero-dependency Cloudflare Worker backend for Billet v4.6.7+.

## Endpoints
- `POST /api/auth/google/token` — Exchanges Desktop PKCE `code` + `codeVerifier` + `redirectUri` using `BILLET_GOOGLE_OAUTH_CLIENT_SECRET` at `https://oauth2.googleapis.com/token`.
- `POST /api/licenses/activate` — Verifies Google ID token (`RS256`), checks owner allowlist / D1 overrides / live Stripe purchases, enforces the 3-device seat limit in D1 (`409 SEAT_LIMIT_REACHED`), and mints a hardware-bound `SF2.<payload_b64>.<sig_b64>` Ed25519 license token.
- `POST /api/licenses/deactivate` — Frees a device seat in D1 for the signed-in user.
- `GET /api/updates/latest?os=windows|linux` — Reads `billet/<os>/latest.json` from private R2 (`BILLET_RELEASES_R2`) and returns `{ version, sha256, sizeBytes, changelog, downloadUrl, expiresInSeconds }` with a short-lived SigV4 presigned R2 URL.

## Private R2 Manifest Format (`billet/windows/latest.json` & `billet/linux/latest.json`)
```json
{
  "version": "4.6.7",
  "sha256": "<lowercase_64_char_sha256_hex>",
  "sizeBytes": 151652864,
  "changelog": "Summary of changes in v4.6.7",
  "objectKey": "billet/windows/Billet-4.6.7.exe"
}
```
For Linux (`billet/linux/latest.json`), set `"objectKey": "billet/linux/Billet-4.6.7-x86_64.AppImage"`.

## Environment Secrets
Set these as **Encrypted Secrets** on the Cloudflare Worker (**Settings → Variables and Secrets**):
- `BILLET_GOOGLE_OAUTH_CLIENT_SECRET`
- `BILLET_GOOGLE_OAUTH_CLIENT_ID`
- `BILLET_ED25519_PRIVATE_KEY`
- `STRIPE_SECRET_KEY`
- `R2_ACCOUNT_ID`
- `R2_ACCESS_KEY_ID`
- `R2_SECRET_ACCESS_KEY`
