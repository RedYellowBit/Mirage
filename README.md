# Mirage

Mirage is a bank app prototype that catches stolen session tokens after login.
When a request arrives without a valid browser signature, we route it to a decoy account and log every move.

## Why we built it

Passkeys protect login well, so an attacker cannot easily sign in as you.
Once you log in, most apps trust the session token on every request.
If someone steals that token, they can use your session without logging in again.
We built Mirage so a stolen token alone only opens a fake view while the real owner stays safe and gets alerted.

## Architecture

```mermaid
flowchart TD
    U[Real user] -->|Passkey login| S[Session token and browser signing key]
    S --> C{Mirage check: valid signature, fresh, not reused?}
    H[Attacker with stolen token] --> C
    C -->|Yes| R[Real account]
    C -->|No| D[Decoy account and fake files]
    D --> L[Encrypted and signed audit log]
    L --> A[Risk score and incident report]
    A --> O[Owner gets alert and kills session]
```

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
- There is no per-client rate limiting or HTTPS setup (`localhost` only).
- The decoy account and honeytoken (`admin-passwords.txt`) run on the same server as the real application.

## What we plan next

- Add token rotation schedules, and rate limiting.
- Move user records, sessions, and audit logs out of local JSON files into persistent storage.
- Isolate the decoy environment from the main application server.
- Add automated tests for passkey flows and honeytoken alerts.

We built Mirage at a hackathon with help from AI tools.
