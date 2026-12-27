# @uselinkpilot/sdk

Typed client for the [LinkPilot](https://uselinkpilot.com) API v1.

Product: <https://uselinkpilot.com> · Docs and API reference: <https://uselinkpilot.com/developers>

```bash
npm install @uselinkpilot/sdk
```

## Secrets are encrypted in your process

This is the part that differs from most API clients. LinkPilot's API **will
not accept a plaintext secret**: it takes ciphertext and an `enc_version`, and
rejects a `payload` field outright. LinkPilot never receives the decryption
key and cannot read what it stores.

So the SDK encrypts locally with AES-GCM-256, sends only the ciphertext, and
stitches the key onto the returned URL for you:

```ts
import { LinkPilot } from "@uselinkpilot/sdk";

const lp = new LinkPilot({ apiKey: process.env.LINKPILOT_API_KEY });

const secret = await lp.secrets.create({
  secret: "db password: hunter2",
  ttlSeconds: 3600,
});

console.log(secret.shareUrl);
// https://shrd.link/s/abcdefghij#k=<key>
```

**Send `shareUrl`, not `secretUrl`.** The part after the `#` is the key.
Browsers never transmit it, which is why LinkPilot cannot see it. A URL
without that fragment opens nothing, for anyone, including us. There is no
recovery path: lose the share URL and the secret is gone.

A passphrase is a real second factor, not a label. It is stretched with
PBKDF2-SHA256 and folded into the key, so neither the link alone nor the
passphrase alone decrypts. Only a salted verifier of it is ever sent, derived
from the same stretch as the key, so the server can refuse to hand out the
ciphertext without holding anything it could check faster than the key can
be guessed. Opening a secret with `secrets.reveal` (below) does send the
passphrase to LinkPilot, which checks it against the verifier before handing
out the ciphertext, as the reveal page does.

```ts
await lp.secrets.create({ secret: "…", passphrase: "correct horse" });
```

The passphrase is normalized to Unicode NFKC before it is stretched. The
same visible passphrase can be different bytes on
two devices: a precomposed `é` or an `e` plus a combining accent, or
full-width characters from a Japanese input method. Without normalization the
recipient types the right passphrase and cannot decrypt. It is never trimmed
and never case-folded, and an ASCII passphrase produces the same bytes as
before.

To open a secret yourself, pass the passphrase as it was typed to
`crypto.decryptPayload` or `crypto.resolveContentKey`. They try the NFKC
form, the string as typed, NFC and NFD, and use the one whose key
authenticates the ciphertext, so secrets written before this rule still open.
If you call the API without the SDK, send `passphrase_hash` as the verifier
`crypto.derivePassphraseVerifier(nfkcPassphrase, salt)` returns, where `salt`
is the 16-byte salt in your `v1p.` ciphertext:

```
v2.<b64u(salt)>.<b64u(V)>
V = HKDF-SHA256(ikm = PBKDF2-SHA256(NFKC(passphrase), salt, 210000, 32),
                salt = salt, info = "linkpilot-passphrase-verifier-v2", len = 32)
```

The server also still accepts the SHA-256 hex of the passphrase that SDK
builds before 0.1.6 sent, so secrets they created keep opening.

### View limits

`maxViews` sets how many reveals the secret survives, from 1 to 10. `null`
or `"unlimited"` keeps it readable until it expires or is revoked. The
server default is 1.

```ts
const s = await lp.secrets.create({ secret: "…", maxViews: 3 });
s.maxViews;  // 3
s.viewsUsed; // 0
```

`burnAfterRead` still works as an alias (`true` is one view, `false` is no
limit). If you pass both and they disagree, `create` throws before anything
is encrypted or sent.

### Credential templates

A template gives the recipient labelled fields with a copy button each,
instead of one block of text. The fields are encrypted with the rest of the
secret; only the template id is sent in clear.

```ts
import { SECRET_TEMPLATES } from "@uselinkpilot/sdk";

await lp.secrets.create({
  template: "website_login",
  fields: { url: "https://app.example.com", username: "ana", password: "…" },
});

// The ids, field keys, labels and required flags:
SECRET_TEMPLATES.map((t) => t.id);
// website_login, hosting, domain_registrar, google_ads, meta_business, database, wifi, ssh_key
```

If you encrypt yourself, `buildTemplatePayload(id, fields)` returns the
plaintext to encrypt (`{"v":2,"template":"<id>","fields":{…}}`) and
`parseTemplatePayload(text)` reads one back.

### Limiting who can open it

On Pro and above, `allowedRecipient` limits a secret to one address or to
anyone at one domain. Before the reveal, the reader types their address and
gets a 6-digit code by email. Only a reader who enters the code receives the
ciphertext. This is an access check on top of the link, not part of the
encryption.

```ts
const s = await lp.secrets.create({
  secret: "…",
  allowedRecipient: { email: "ana@client.com" }, // or { domain: "client.com" }
});
s.allowedRecipient; // { email: "a***@client.com" }
```

The API returns the address masked to its first character, in `create`,
`list` and `get` alike. On a plan without recipient verification the call
fails with `LinkPilotApiError` code `plan_required` (HTTP 403), and
`upgradeUrl` says where to upgrade.

### Checking a secret

`secrets.get(id)` returns one secret's metadata without spending a view.
Use it to see whether the recipient has opened it yet:

```ts
const s = await lp.secrets.get(created.id);
s.status;     // "active", "burned", "expired" or "revoked"
s.views_used; // reveals so far
s.max_views;  // the view limit, or null for none
```

`secrets.list()` returns the same object for every secret, newest first.
Neither returns the payload.

### Opening a secret

`secrets.reveal(shareUrl)` does what the reveal page does: it fetches the
ciphertext and decrypts it in your process. **It spends a view**, so on a
one-view secret it destroys it. It takes no API key, and the key in the
`#k=` fragment is never sent. A link without its key is refused before any
request, so no view is spent on it.

```ts
const status = await lp.secrets.inspect(shareUrl); // no view spent

let verification: string | undefined;
if (status.requiresVerification) {
  // The sender limited the secret to an address or a domain.
  // status.verificationHint looks like "a•••@c•••.com".
  const { challengeId } = await lp.secrets.verifyStart(shareUrl, "ana@client.com");
  const code = "…"; // the 6-digit code from the email
  ({ verificationToken: verification } = await lp.secrets.verifyCode(shareUrl, challengeId, code));
}

const opened = await lp.secrets.reveal(shareUrl, { verification });
opened.text;     // the plaintext
opened.template; // labelled fields, when it was created from a template
```

Errors from this endpoint are `SecretRevealError`, with codes such as
`verification_required`, `recipient_not_allowed`, `wrong_code` (with
`attemptsLeft`), `code_expired`, `passphrase_required`, `wrong_passphrase`,
`burned`, `expired` and `revoked`. The verification token is valid for 15
minutes, so a wrong passphrase does not need a new code.

## Short links

```ts
const link = await lp.links.create({ url: "https://example.com/launch", tags: ["campaign"] });
const page = await lp.links.list({ limit: 20 });
await lp.links.delete(link.id);
```

`links.upsert(slug, body, { idempotencyKey })` creates the link with that
slug or updates it if your workspace already has it (`PUT /links/{slug}`).
Use it to sync links from another system or to re-run an import. On
shrd.link, a slug another workspace already uses is a `409 conflict`.

```ts
const { link, created, replayed } = await lp.links.upsert(
  "spring-sale",
  { url: "https://example.com/sale", tags: ["campaign"] },
  { idempotencyKey: crypto.randomUUID() },
);
```

`links.update(id, changes)` changes only the fields you pass (`PATCH`):
`url`, `title` (`null` clears it), `tags`, `status` (`"active"` or
`"paused"`), `expiresAt` and `startAt`.

`startAt` schedules when a link goes live, on `create`, `upsert` and
`update`. Before it, visitors see a holding page instead of the redirect. It
must be in the future; a past time is a `400 invalid_request`. `null` makes
the link live now. On `upsert`, leaving `startAt` out keeps an existing
link's time.

```ts
await lp.links.create({ url: "https://example.com/launch", startAt: new Date("2027-01-04T09:00:00Z") });
await lp.links.upsert("launch", { url: "https://example.com/launch", startAt: null }); // live now
await lp.links.update(link.id, { startAt: "2027-02-01T09:00:00Z" });
```

With an `Idempotency-Key`, a retry of the same request within 24 hours gets
the stored response instead of writing twice. The same key with a different
body is a `409 conflict`.

## Errors

Branch on a code rather than matching message text:

```ts
import { LinkPilotApiError } from "@uselinkpilot/sdk";

try {
  await lp.links.create({ url });
} catch (e) {
  if (e instanceof LinkPilotApiError) {
    // plan_limit, pro_required or plan_required
    if (e.needsUpgrade) console.error(`Not on this plan. ${e.upgradeUrl}`);
    else if (e.isRetryable) console.error(`Retry in ${e.retryAfterSeconds ?? 5}s`);
    else if (e.isDisabled) console.error("The API is not enabled for this deployment yet.");
  }
}
```

## Requirements

Node 20+, Deno, Bun, or any runtime with WebCrypto. No dependencies.

## Verifying the encryption

`test/crypto.vectors.test.ts` runs the same committed known-answer vectors the
LinkPilot web app uses. If this package and the web app ever disagree about
the wire format, those tests fail. `test/passphraseNormalization.test.ts`
does the same for passphrase normalization, including secrets written before
the rule existed. The format is specified in `docs/secret-encryption.md` in
the LinkPilot repository.
