# Changelog

Both packages share a version number.

## 0.2.0 (unreleased, 2026-12-16)

### @uselinkpilot/sdk

- `secrets.create` takes `maxViews`: 1 to 10, or `null` / `"unlimited"` for no
  view limit. `burnAfterRead` still works as an alias. If both are passed and
  disagree, `create` throws before anything is encrypted or sent. The result
  has `maxViews`, `viewsUsed` and `template`.
- Credential templates: `secrets.create({ template, fields })` builds the v2
  plaintext (`{"v":2,"template":"<id>","fields":{…}}`), encrypts it, and sends
  only the template id in clear. `SECRET_TEMPLATES` lists the ids, fields,
  labels and required flags. `buildTemplatePayload`, `parseTemplatePayload`
  and `validateTemplateFields` are exported for callers that encrypt
  themselves.
- `links.upsert(slug, body, { idempotencyKey })` calls `PUT /links/{slug}` and
  reports whether the link was created and whether the response was replayed.
- `links.update(id, changes, { idempotencyKey })` calls `PATCH /links/{id}`,
  including `startAt` (scheduled go-live), `expiresAt` and `status`.
- `Link` has `domain`, `status` and `start_at`; `SecretSummary` has
  `max_views`, `views_used` and `template`.
- New error code `conflict` (409).
- Opening a secret: `secrets.inspect`, `secrets.verifyStart`,
  `secrets.verifyCode` and `secrets.reveal` call the reveal endpoint the
  reveal page uses, and decrypt in your process. `reveal` spends a view. It
  refuses a link without its `#k=` key before any request, and sends the
  verification token in `x-linkpilot-verification`. Errors from that endpoint
  are `SecretRevealError`. `ClientOptions.revealUrl` overrides the endpoint.

### linkpilot (CLI)

- `secrets create` (same as `secret`): `--max-views <n|unlimited>`,
  `--template <id>` with a prompt for each field in a terminal, or
  `--field key=value` (repeatable, `key=-` reads stdin) and
  `--field-file key=path` outside one. A password passed on the command line
  prints a warning.
- `secrets reveal <link>`: asks for the passphrase and, for a secret limited
  to certain recipients, the email address and the emailed code. Outside a
  terminal: `--email` sends the code and exits with code 2, then
  `--challenge <id> --code <code>` opens the secret.
- `secrets templates`, `secrets list`, `secrets revoke`.
- `links upsert <slug> --url …` with `--idempotency-key` and `--start-at`
  (sent as a second, PATCH request), `links update <id>`, `links create`,
  `links list`.
- `login` printed `[object Object]` for the plan; it now prints its name.

## 0.1.6 and earlier

See the git tags `v0.1.0` to `v0.1.6`. 0.1.6 (SDK only) sends the salted v2
passphrase verifier; 0.1.5 normalizes passphrases to NFKC; 0.1.4 binds the
default fetch so the client works on Cloudflare Workers.
