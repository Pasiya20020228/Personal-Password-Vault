# Recovery Backend Setup (planned — Phase 5)

> **Not active in this build.** Phase 1 has no recovery code, no Firebase code and no
> `firebase/` folder; `pvault/recovery/` is an empty placeholder and the "Forgot your master
> password?" and "Recovery emails" screens are previews that say the feature is not available.
> This document describes the **planned** design and the Firebase/Google Cloud setup you will
> need in Phase 5. Details are expected to be reviewed and finalised before any code is written.

## 1. Requirements the recovery design must satisfy

- Two **different** recovery email addresses, both verified before recovery is enabled.
- An **offline recovery key** generated on the device, shown **once**, and confirmed by the user
  as stored offline.
- **OTPs only authorise recovery** — they never encrypt, decrypt or unlock anything by
  themselves.
- OTP validity **5 minutes**, maximum **5 attempts**, a **resend cooldown**, and server-side
  **rate limiting**.
- Recovery authorisation and local sessions are **invalidated after use**.
- A successful recovery **preserves every encrypted account record** (only the key wrapping
  changes).
- The encrypted vault data, the recovery key and the email inboxes are all needed; losing the
  recovery key or access to either email means recovery is impossible by design.

## 2. Planned cryptographic design

### 2.1 Offline recovery key

- Generated on the device from the OS CSPRNG: **256 bits of entropy**, displayed as grouped
  characters (for example Base32 groups or words with a check group — the exact encoding and
  checksum are decided in Phase 5 so typos are caught before an attempt is spent).
- Shown once at enrolment; the user must confirm it has been saved offline before recovery is
  enabled.
- **Never** sent to the backend, written to Google Sheets or emailed. The backend never stores
  it. At enrolment the client registers a **verifier** derived from the key (for example an
  HMAC-based proof using a subkey from HKDF) so the backend can require proof that the caller
  holds the recovery key before sending any OTPs; because the key is random 256-bit material,
  the verifier does not weaken it.

### 2.2 Wrapping the DEK for recovery

- `recovery_KEK = HKDF-SHA256(ikm = recovery key, salt = per-enrolment random salt, info = "pvault|recovery_wrapper|v1")`.
- The **same DEK** is sealed with `recovery_KEK` using AES-256-GCM with a fresh nonce and an
  AAD that binds the vault ID and a wrapper type/version distinct from master-password wrappers.
- The resulting **recovery wrapper** is stored with the vault's key wrappers (locally and in
  `VaultConfig` in Google Sheets once Phase 3 exists), so it is available on a new device.
- On recovery: the DEK is unwrapped with the recovery key, a **new master-password wrapper**
  (next version, fresh salt and nonce) replaces the old master wrapper, and the recovery wrapper
  is rotated. Account records are never touched. The old master password and the old recovery key
  stop working.

### 2.3 Protecting the recovery email addresses

How can the backend email an OTP without storing plaintext emails anywhere? Planned resolution:

1. Emails are normalised on the device, then encrypted at rest with an **email subkey** derived
   from the recovery key via HKDF with its own `info` label (distinct from the wrapper subkey),
   AES-256-GCM, AAD binding the vault ID. The ciphertext is stored in the encrypted vault data
   and in the `RecoveryMetadata` worksheet so a new device can read it after the recovery key is
   entered.
2. The backend stores only a keyed **HMAC-SHA256 digest** of each address (keyed with a secret
   pepper in Secret Manager) as a channel identifier, for OTP binding and rate limiting.
3. The recovery flow therefore asks for the **recovery key first**. The client derives the keys
   locally, unwraps the DEK, decrypts the addresses and shows only masked forms
   (`so•••@example.com`). When the user confirms "Send codes", the client sends the plaintext
   addresses over HTTPS to the backend **only for delivery**; the function uses them transiently
   to call the email provider, does not persist or log them, and keeps only the digests.
4. Alternative to weigh in Phase 5: have the user type the two addresses during recovery and let
   the backend compare their digests with the stored values. That reveals the addresses to the
   backend only at recovery time regardless; the chosen order (recovery key first) is what lets
   the app show masked hints.

### 2.4 OTP and authorisation policy (server-enforced)

| Control | Planned rule |
|---|---|
| OTP format | Random code from a CSPRNG, 6–8 digits (decided in Phase 5) |
| OTP storage | Only a keyed hash (HMAC with a Secret Manager pepper) is stored — never the code itself |
| Expiry | 300 seconds (5 minutes) |
| Attempts | At most 5 verification attempts per OTP/session, then the session is dead |
| Resend cooldown | 60 seconds before a code can be resent; new code invalidates the previous one |
| Rate limiting | Per vault, per channel digest, and per app instance/IP; progressive backoff on abuse |
| Channels | One OTP to **each** of the two addresses; both must verify |
| Concurrency | One active recovery session per vault; starting a new one invalidates the old |
| Authorisation token | Short-lived (about 10 minutes), single-use, stored hashed, bound to the session and vault |
| After use | Session marked used; authorisation unusable; enrolment rotated (new recovery key required); local sessions invalidated |
| Enumeration safety | Generic responses that do not reveal whether an address is enrolled |
| Logging | No plaintext emails, OTPs, tokens or recovery keys in logs; audit records use IDs only |

## 3. Planned backend architecture

- **Firebase project** (Google Cloud underneath), separate from the Phase 3 project is
  recommended for isolation.
- **Cloud Functions (2nd generation, Python)** exposing HTTPS JSON endpoints. The code will live
  in `firebase/functions/` (not yet created).
- **Firestore (Native mode)** for short-lived OTP/session state and rate limits, with TTL
  policies so expired documents disappear. Security rules deny all direct client access; only
  the functions' Admin SDK touches it.
- **Secret Manager** for the email API key, the OTP pepper, the channel-digest pepper and any
  token-signing secret.
- **Transactional email** through an HTTPS API (for example Resend or SendGrid) — chosen in
  Phase 5. No SMTP credentials are shipped in the app.
- **Firebase App Check** to make abuse harder: Play Integrity on Android and a custom-provider
  approach on Windows (to be verified in Phase 5; desktop attestation is never perfect, which is
  why the proof-of-recovery-key check, rate limits and 256-bit recovery key matter more).
- The client never talks to the email provider; only the backend holds that API key.

### 3.1 Planned endpoints (draft — names and payloads will be finalised in Phase 5)

| Endpoint | Purpose |
|---|---|
| `POST /v1/recovery/enrol/start` | Validate recovery-key proof, create an enrolment session, send one OTP to each address |
| `POST /v1/recovery/enrol/verify` | Verify both OTPs; store the recovery-key verifier and channel digests; enable recovery |
| `POST /v1/recovery/start` | After proof of the recovery key, send OTPs to both channels (rate-limited) |
| `POST /v1/recovery/resend` | Resend after the cooldown |
| `POST /v1/recovery/verify` | Verify both OTPs; issue a single-use authorisation token |
| `POST /v1/recovery/complete` | Consume the authorisation, revoke sessions, rotate the enrolment |

### 3.2 Planned Firestore collections

| Collection | Contents |
|---|---|
| `recoveryEnrolments/{vaultId}` | Recovery enabled flag, verifier, channel digests, timestamps, enrolment salt/metadata |
| `recoverySessions/{sessionId}` | Vault ID, state (`pending` / `authorised` / `completed` / `expired`), OTP hashes, `expiresAt`, per-channel attempts, `lastSentAt`, resend count, authorisation hash and expiry, App Check claims |
| `rateLimits/{key}` | Counters and windows (TTL policy) |

## 4. Firebase / Google Cloud setup steps (for Phase 5)

1. **Create a Firebase project** at <https://console.firebase.google.com/> (you can add it to an
   existing Google Cloud project or create a new one; a separate project is recommended).
2. **Upgrade to the Blaze (pay-as-you-go) plan** — Cloud Functions 2nd gen, outbound email calls
   and Secret Manager usage generally require a billing account. Set a **budget alert** (for
   example a few dollars) so a bug or abuse cannot silently run up charges.
3. **Enable Firestore** in Native mode and set production rules to deny all direct client reads
   and writes (the functions use the Admin SDK and bypass rules). Configure a TTL field policy
   for sessions and rate-limit documents.
4. **Enable the required APIs** when prompted by the console: Cloud Functions, Cloud Build,
   Artifact Registry, Secret Manager, App Check, Cloud Logging/Monitoring.
5. **Configure App Check**: register the Android app once the package name is fixed in Phase 7
   (the Flet org is `com.personalvault`); enable the Play Integrity provider. Register the
   Windows/desktop app with a custom provider and plan how the desktop client obtains its App
   Check token (custom-provider flow with a service account on a small trusted exchange
   endpoint). Turn on enforcement for the recovery functions.
6. **Choose and configure an email provider** (Resend or SendGrid):
   - Create an account and verify a sending domain (SPF, DKIM and DMARC DNS records) or use the
     provider's permitted sender.
   - Create an API key restricted to sending.
7. **Create Secret Manager secrets**:
   - `recovery-email-api-key` — the provider key.
   - `otp-pepper` and `channel-digest-pepper` — random 32-byte secrets (`secrets.token_urlsafe(32)`
     or equivalent, generated outside the repo).
   - Grant only the Cloud Functions service account `secretmanager.secretAccessor` on these
     secrets.
8. **Deploy the functions** from `firebase/functions/` (created in Phase 5) using the Firebase
   CLI (`firebase init functions`, `firebase deploy --only functions`). They are not in the
   repository yet.
9. **Configure the app** with the backend base URL and App Check configuration. No secret is
   ever embedded in the desktop or mobile app.
10. **Test**: Firebase Emulator Suite (Firestore + Functions) with a mocked email provider for
    automated tests, then a real end-to-end recovery rehearsal on a fresh install. Abuse cases to
    verify: wrong OTP 5 times, expired OTP, resend too early, floods, replayed authorisation,
    reused session, rotated recovery key.

**Files that must never be committed:** `firebase/.env*`, `service-account*.json`, any Firebase
service account key, email API keys, exported OAuth credentials. `.gitignore` already covers
these patterns.

## 5. What the backend must never receive or store

| Must never reach the backend in plaintext (or at all) | Notes |
|---|---|
| Master password | Never leaves the device |
| DEK / KEK | Never leaves the device in plaintext; only ciphertext key wrappers may sit in Google Sheets (`VaultConfig`) |
| Recovery key | Never sent anywhere; the backend holds only a verifier |
| Account data (titles, usernames, passwords, URLs, notes) | Ciphertext only, in the encrypted vault data |
| Recovery email addresses | Never persisted or logged; only a keyed HMAC digest is stored, and the address is transiently seen for OTP delivery |
| OTP codes | Only keyed hashes are stored |

## 6. Recovery flow (planned)

**Enrolment (unlocked vault → Settings → Recovery emails)**
1. Enter two different recovery addresses; the app validates and normalises them.
2. Backend sends one OTP to each address; you enter both codes (5-minute expiry, 5 attempts).
3. The device generates the recovery key and shows it once; you confirm you stored it offline.
4. The app creates the recovery wrapper and encrypted-email metadata, registers the verifier and
   channel digests with the backend, and (with Phase 3) uploads the encrypted metadata. Settings
   then shows only masked addresses.

**Recovery ("Forgot your master password?" on the lock screen)**
1. Enter the recovery key → the client derives its keys, unwraps the DEK, decrypts the addresses
   and shows them masked.
2. Confirm to send codes → the backend sends one OTP to each address.
3. Enter both OTPs → the backend verifies and issues a single-use authorisation.
4. Choose a new master password → a new master-password wrapper replaces the old one; accounts
   are untouched.
5. The app completes the recovery, the backend invalidates the session and local sessions, and a
   **new recovery key** is generated and shown once (the old one no longer works).

Recovery on a **new device** also requires the encrypted vault to be available there, i.e. the
Phase 3 Google Sheets sync must be connected and authorised on the new device. Without the
recovery key, access to both inboxes, or a copy of the encrypted vault, recovery is impossible.

## 7. Status in Phase 1 and preparation checklist

- No recovery code, no Firebase dependencies, no `firebase/` folder.
- The lock screen's "Forgot your master password?" link opens a preview explaining that
  recovery arrives in Phase 5; "Recovery emails" in Settings is its enrolment preview.
- If you forget your master password today, the vault cannot be recovered.

Checklist for when Phase 5 approaches:

- [ ] Decide on the Firebase project name and create it.
- [ ] Enable billing (Blaze) with a budget alert, or decide to test only against the emulators.
- [ ] Choose the email provider and a sending domain; prepare DNS access for SPF/DKIM/DMARC.
- [ ] Decide the recovery key format (length/groups/checksum) and OTP digit count with the
      developer during the Phase 5 design review.
- [ ] Confirm the email-address privacy trade-off described in §2.3.
