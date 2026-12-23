Account signup for a native iOS app, without a browser and without a captcha.

The website's signup form (`/web/signup`) can be protected by a captcha, which a native
app can't solve. This module adds a JSON-RPC signup for the app, protected instead by
[Apple App Attest](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity):
the app proves that the request comes from a genuine, unmodified installation of the
app (signed by your Apple team) on a genuine Apple device.

1. The app asks `POST /auth_signup_app_attest/challenge` for a challenge: a timestamp
   and random value signed by this server (HMAC with `database.secret`), valid for 15
   minutes. Nothing is stored.
2. It creates an App Attest key and has Apple attest it, with
   `SHA-256("<challenge>\n<login>\n<name>")` as client data. The attestation is thus
   bound to the challenge and to the account it signs up.
3. It sends the challenge, the key id, the attestation and the account data (name,
   email, password) to `POST /auth_signup_app_attest/signup`. The server checks the
   challenge and the attestation (certificate chain up to the Apple App Attestation
   Root CA, nonce, app id, new key, environment), then creates the account like the
   website's signup (signup must be open, valid and unique email, template user) as a
   portal user, signs it in and returns the session info, like
   `/web/session/authenticate`.

Each App Attest key can sign up one account only (Settings > Users & Companies > App
Signups). Signups are also rate limited per IP address (5 per hour, challenges 30 per
hour, per server process). The users list can be filtered and grouped by the app an
account signed up in.

The module can also serve `/.well-known/apple-app-site-association`, so links of this
site (e.g. in emails) open the app (universal links).

Other modules can change what happens after the attestation was checked: override
`_app_signup_create_user` (e.g. to create the account unconfirmed) and
`_app_signup_response` (e.g. to ask for an email confirmation code instead of signing
in). `auth_signup_app_attest_android` adds the same signup for Android apps.
