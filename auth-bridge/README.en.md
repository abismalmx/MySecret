# MySecret Mobile Biometric Bridge for Cloudflare Pages

**English** • [Versión en Español](README.md)

This folder contains the standalone static Web application (PWA) to enable **fingerprint, Face ID, and Touch ID biometric unlocking** in Obsidian for **mobile devices (Android and iOS / iPhone / iPad)**.

---

## 🚀 How to deploy for free on Cloudflare Pages in 1 minute

1. Go to [dash.cloudflare.com](https://dash.cloudflare.com/) (100% free, no credit card required).
2. In the sidebar menu, navigate to **Workers & Pages** > **Create application** > **Pages** tab.
3. Select **Upload assets** (Direct upload).
4. Enter a project name (for example: `my-vault-auth`).
5. Drag and drop this `auth-bridge/` folder directly onto the browser and click **Deploy site**.
6. Cloudflare will instantly provide a free HTTPS URL, such as:
   `https://my-vault-auth.pages.dev`
7. Open Obsidian on your mobile device (Android or iPhone), go to **Settings > MySecret > Mobile Biometric Unlock**, and paste your Cloudflare Pages URL.

That's it! You can now use your biometric sensor (Fingerprint or Face ID) to unlock your encrypted vault on mobile.  
Once opened for the first time, the Web app is locally cached via its Service Worker (offline PWA) and operates seamlessly even without an Internet connection.

## Firefox on Android

Firefox for Android added WebAuthn PRF in [version 149](https://bugzilla.mozilla.org/show_bug.cgi?id=1958716). Unlocking also requires the passkey provider to return the PRF secret. Android may accept your fingerprint even when the provider or credential returns no PRF result.

If the bridge reports missing PRF, return to Obsidian and use your password or start a new session with the browser and provider that work with that credential. If the bridge confirms verification but Firefox stays open, tap **Abrir Obsidian** (Open Obsidian) and check **Settings > Open links in apps** in Firefox. [Mozilla Support](https://support.mozilla.org/en-US/kb/set-firefox-android-open-links-native-apps)

---

## 🔒 Cryptographic Architecture & Security Guarantees

The biometric bridge implements a hardened authentication architecture engineered to defeat replay, tampering, and impersonation attacks:

| Security Feature | Cryptographic Mechanism & Guarantee |
| :--- | :--- |
| **Full WebAuthn Assertion Verification** | Obsidian cryptographically verifies the signature against the registered credential public key using hardware-backed authenticators. |
| **Obsidian-Generated Single-Use Challenge** | Mitigates replay attacks by validating nonces and timestamps generated inside Obsidian per ceremony. |
| **Pinned RP ID & Registrable Domain** | A credential enrolled on your `pages.dev` project domain cannot be reused from any other origin. |
| **HKDF-SHA256 Key Derivation** | Raw **ECDH P-256** shared secrets pass through HKDF (NIST SP 800-56A) before deriving symmetric session keys. |
| **Strict AAD Binding** | Authenticated data binds the protocol version, action, session ID, and vault token. |
| **One-Way Vault Binding** | The actual vault ID never leaves Obsidian; only a one-way SHA-256 binding (`vb`) is passed in the URL fragment. |
| **Strict CSP & Referrer Policy** | `Content-Security-Policy: default-src 'self'` and `Referrer-Policy: no-referrer` block script injections and data exfiltration. |
| **Subdomain Isolation (`pages.dev`)** | Because `pages.dev` is listed on the *Public Suffix List*, each project operates in an isolated WebAuthn RP ID credential boundary. |

> **Security headers:** the `_headers` file in this folder (applied automatically by Cloudflare Pages) adds `frame-ancestors`/`X-Frame-Options` against clickjacking; those do not work inside a `<meta>` tag. Deploy the whole folder.

## Firefox for Android: fingerprint accepted, but PRF is missing

Brave is the primary choice and **Continuar en Firefox** is secondary. The Firefox button runs the entire ceremony inside Firefox; only the Brave button switches browsers. Opening the bridge directly in Brave preserves its automatic flow.

Firefox registration enables PRF with `prf: {}` in `create()`, then evaluates it in `get()` using `evalByCredential`, the enrolled credential and the same salt. The actual result of `get()` is checked even if `create()` reported PRF disabled; an unlock without the secret is never accepted. This is a WebAuthn-compatible request variant, not a confirmed fix for the reported phone.

Brave retains create-time evaluation and the `eval` request during authentication. If creation returns the secret, no extra assertion is requested.

If the targeted Firefox request omits PRF, discovery is retried once using `eval`. The challenge, RP and salt are preserved, user verification remains required, and a different credential is rejected. Brave remains an alternative if this fails; a browser handoff is not considered native Firefox support.

Errors include a non-sensitive stage code: `PRF_DISABLED_AT_CREATE`, `PRF_GET_EXTENSION_OMITTED`, `PRF_GET_NO_OUTPUT`, `PRF_DISCOVERY_EXTENSION_OMITTED`, `PRF_DISCOVERY_NO_OUTPUT`, `PRF_DISCOVERY_REQUEST_FAILED` or `PRF_DISCOVERY_CANCELLED_OR_EXPIRED`. These identify the failing stage, not the provider or browser responsible. No secret, salt or credential ID is included.

The Brave link opens the same HTTPS origin with session parameters in its fragment rather than a server query. Installed Brave stable is required. The default browser is unchanged. If the Obsidian session expires before completion, start another unlock.

Deploy the entire updated folder. The Service Worker cache is `v7`. Automated tests use simulated credential-provider responses; physical Firefox Android verification remains pending. The user's test confirmed that the previous discovery attempt did not solve their failure.
