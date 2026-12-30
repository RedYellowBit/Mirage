# Mirage

Mirage is a bank app prototype that catches stolen session tokens after login.
When a request arrives without a valid browser signature, we route it to a decoy account and log every move.

## Why we built it

Passkeys protect login well, so an attacker cannot easily sign in as you.
Once you log in, most apps trust the session token on every request.
If someone steals that token, they can use your session without logging in again.
We built Mirage so a stolen token alone only opens a fake view while the owner can review recorded events.

## Architecture

```mermaid
flowchart TD
  Browser[Browser passkey] --> Challenge[Consume login challenge]
  Challenge --> Session[Bind session to public key]
  Session --> Check{Live session?}
  Check -->|No| Deny[401]
  Check -->|Yes| Verify{Fresh signature and unused nonce?}
  Verify -->|Yes| Owner[Owner actions]
  Verify -->|No| Decoy[Decoy or hidden console]
  Decoy --> Audit[(Signed encrypted event log)]
  Owner -->|Rotate| Revoke[Invalidate old token]
  Revoke --> Audit
```

A session is process-local. The record file and key file must survive restarts together. The simulated accounts never move money.

After passkey login, the browser creates a non-exportable ECDSA P-256 key pair and sends the public key to the server.
Every API request sends the session token, a timestamp, a unique nonce, and an ECDSA signature over the request.
If the signature is missing, stale, or reused, the server sends decoy account data and fake `admin-passwords.txt` content instead of blocking right away.
All user records and audit log entries are encrypted with ML-KEM-768 + X25519 and AES-256-GCM, and the log chain and incident reports are signed with ML-DSA-65.

## What we used

- Node.js and Express for the backend server and API routes
- `@simplewebauthn/server` and `@simplewebauthn/browser` for passkey registration and login
- Web Crypto API (ECDSA P-256) and Node `crypto` for per-request signing and verification
- `@noble/post-quantum` (`ml_kem768_x25519` and `ml_dsa65`) with AES-256-GCM for vault encryption and signed logs
- Plain HTML, CSS, and JavaScript for the dashboard and security console
- Optional Google Gemini API (`GEMINI_API_KEY`) for incident summaries

## How to run it

1. Install dependencies:
   ```bash
   npm install
   ```
2. Start the server:
   ```bash
   npm start
   ```
3. Open `http://localhost:3000` in your browser.

To enable optional AI incident summaries in PowerShell:
```powershell
$env:GEMINI_API_KEY="your-key"; npm start
```

## How to try the demo with two browsers

1. Open `http://localhost:3000` in Browser 1 (the owner).
2. Enter a username, click **Register passkey**, and then click **Log in**.
3. Click **Demo: copy my session token**.
4. Open `http://localhost:3000` in Browser 2 (or an incognito window), expand **Demo: use a stolen token**, paste the token, and click **Enter**.
5. In Browser 2, view the account, open **Statement**, open `admin-passwords.txt`, or submit a transfer. Browser 2 sees fake balances and decoy content.
6. Check Browser 1. The Security console shows the alert, the verified audit log count, and the rule-based risk score (`HIGH` for missing signatures, `CRITICAL` for opening `admin-passwords.txt` or trying a transfer).
7. Generate or download the JSON incident report, then click **Kill stolen session** to invalidate the stolen token and issue a fresh one to Browser 1.

## Session checks

Run npm test with Node 24 after npm ci. Tests simulate concurrent signature checks, clock skew, challenge consumption and session rotation. Registration and login each allow one outstanding challenge per username for two minutes. Sessions expire after 30 minutes even after rotation. Reload and sign in again when a session ends.

The server bounds outstanding challenges (1024), sessions (256) and recent nonces per session (4096). At nonce capacity signed requests follow the decoy path until entries expire. This demo assumes one process. Concurrent logins with a stale credential record must retry.

## Honest limits

- This is a prototype only. Users and logs are saved in local JSON files (`db.json` and `keys.json`), and active sessions stay in memory.
- Passkey login and per-request signing are not post-quantum. Only stored records, audit log entries, and report signatures use post-quantum cryptography.
- The hosted demo has a shared request ceiling. It needs a TLS proxy and has no per-client rate limit.
- The decoy account and honeytoken (`admin-passwords.txt`) run on the same server as the real application.

## What we plan next

- Add token rotation schedules, and rate limiting.
- Move user records, and audit logs out of local JSON files into persistent storage.
- Isolate the decoy environment from the main application server.
- Add automated tests for honeytoken alerts.

We built Mirage at a hackathon with help from AI tools.


## Single-process HTTPS demo

Run Node 24 with npm ci and npm test. Keep the application root as the working directory. Configure the hosting proxy to redirect HTTP to HTTPS. Set NODE_ENV to production, MIRAGE_ORIGIN to the exact public HTTPS origin without a trailing slash and MIRAGE_DATA_DIR to an absolute, owner-only directory outside the app and public web root (mode 0700). The server uses IP or HOST and PORT from the site configuration. WebAuthn binds to the configured hostname. Use one stable domain and one Node process. Start with npm start and check /health before testing in a browser.

The process writes keys once and replaces the local database via a temporary file. Keep the private directory on persistent disk and protect backups. Never commit or serve these files. Restarting ends active sessions. A shared cap of 300 POST requests per minute and a 5 MB record limit bound this small demo. It has no availability guarantee. External report generation is disabled in hosted mode. Use fictional data only.

## Threat model and browser regression

The simulated attacker has copied a bearer token but cannot use the owner's browser signing key. A valid token without a fresh signature reaches the decoy. An expired or revoked token gets HTTP 401. This boundary assumes trustworthy page scripts, the TLS endpoint and the host. Same-origin malicious code could request signatures. A host compromise can expose stored keys, and local audit verification cannot detect replacement of the whole store with a valid older snapshot.

With Chrome installed, run these commands after npm ci. The test starts a temporary localhost server on port 19482 with synthetic data and a virtual authenticator. It races identical login responses and signed account requests, checks the decoy, rotation and audit status, then advances the server clock to test expiry. It does not verify hardware or a public relying party.

```sh
npm install --no-save --package-lock=false playwright-core
node checks/browser.cjs
```
