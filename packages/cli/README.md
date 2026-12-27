# linkpilot

Create [LinkPilot](https://uselinkpilot.com) short links and end-to-end
encrypted secret links from your terminal.

Product: <https://uselinkpilot.com> · Docs and API reference: <https://uselinkpilot.com/developers>

```bash
npm install -g linkpilot
linkpilot login
```

## Secrets

```bash
echo 'db password: hunter2' | linkpilot secret
linkpilot secret < credentials.txt
linkpilot secret            # prompts, input hidden
```

**Pipe the secret in.** Passing it as an argument works, and warns, because
it puts the secret in your shell history and in the process list where other
users can see it with `ps`:

```bash
linkpilot secret 'hunter2'
# warning: The secret was passed as a command-line argument, so it is now in
# your shell history and was visible in the process list. …
```

The output is a link with the decryption key in the `#` fragment:

```
https://shrd.link/s/abcdefghij#k=…
```

That key is generated on your machine and never sent. LinkPilot stores
ciphertext, cannot read the secret, and cannot recover it. **If you lose the
printed link, the secret is gone.**

Options: `--ttl 2h` (also `30m`, `7d`, or plain seconds), `--passphrase`,
`--max-views 3` (1 to 10, or `unlimited`; the default is one view),
`--no-burn` (same as `--max-views unlimited`), `--quiet` to print only the URL.

A `--passphrase` is normalized to Unicode NFKC before it is used, so the
recipient can type it on a different keyboard or input method and still open
the secret. It is not trimmed or case-folded.

```bash
URL=$(echo "$TOKEN" | linkpilot secret --ttl 30m --quiet)
```

`linkpilot secrets create` is the same command as `linkpilot secret`.

### Credential templates

A template gives the recipient labelled fields, each with its own copy
button, instead of one block of text. The fields are encrypted with the rest
of the secret.

```bash
linkpilot secrets templates                  # ids and fields
linkpilot secret --template website_login    # asks for each field, password hidden
```

Outside a terminal, pass the fields with `--field key=value`. Use `key=-`
to pipe one value in, so it stays out of your shell history, and
`--field-file key=path` for a file such as an SSH key:

```bash
echo "$DB_PASSWORD" | linkpilot secret --template database \
  --field host=db.internal --field database=app --field user=svc --field password=-

linkpilot secret --template ssh_key --field host=build.example.com \
  --field user=deploy --field-file privateKey=./id_ed25519
```

### Limiting who can open it

On Pro and above, `--allowed-email` limits a secret to one address and
`--allowed-domain` to anyone at one domain. Before the reveal, the reader
types their address and gets a 6-digit code by email. Use one flag or the
other, not both.

```bash
echo "$TOKEN" | linkpilot secret --allowed-email ana@client.com
echo "$TOKEN" | linkpilot secret --allowed-domain client.com
```

On a plan without recipient verification the command fails with the upgrade
link.

### Checking a secret

`secrets get <id>` shows one secret's status, views used, view limit and
recipient rule (the address masked) without spending a view. Use it to see
whether the recipient has opened it yet. It never shows the secret or its key.

```bash
linkpilot secrets get 6b1e…
```

### Opening a secret

```bash
linkpilot secrets reveal 'https://shrd.link/s/abcdefghij#k=…'
```

This decrypts on your machine and prints the secret. **It spends a view**, so
it destroys a one-view secret. No API key is needed, and the key in the link
is never sent. Quote the link so your shell does not treat `#` as a comment.

If the sender limited the secret to an address or a domain, you are asked for
your email address and then for the 6-digit code sent to it. Outside a
terminal it takes two runs:

```bash
linkpilot secrets reveal "$LINK" --email ana@client.com
# A code was sent to ana@client.com. … --challenge <id> --code <6-digit code>
# (exit code 2)
linkpilot secrets reveal "$LINK" --challenge <id> --code 123456
```

`--passphrase` opens a secret that has one; in a terminal you are asked.

## Short links

```bash
linkpilot shorten https://example.com/launch --slug launch --tags campaign,q4
linkpilot links
```

`links upsert` creates the link with that slug, or updates it if your
workspace already has it. It is the command to use for syncing links from
another system or re-running an import. `--idempotency-key` makes a retry
safe: the same key and request within 24 hours writes nothing new.

```bash
linkpilot links upsert spring-sale --url https://example.com/sale \
  --tags campaign --idempotency-key "$(uuidgen)"
```

`links update <id>` changes only the fields you pass: `--url`, `--title`
(`--title=` clears it), `--tags` (`--tags=` clears them), `--status
active|paused`, `--expires-at <iso>|never` and `--start-at <iso>|now`.
Before `--start-at`, visitors see a holding page instead of the redirect.

```bash
linkpilot links update 3f9c… --start-at 2027-01-04T09:00:00Z
```

`--start-at` also works on `links create` and `links upsert`. The time must
be in the future. On `upsert`, `--start-at now` makes the link live now and
leaving the flag out keeps the current time.

```bash
linkpilot links create https://example.com/launch --slug launch --start-at 2027-01-04T09:00:00Z
```

## Authentication

In order of priority:

1. `--key lp_live_…`
2. `LINKPILOT_API_KEY` — use this in CI
3. the file written by `linkpilot login`

The file lives in your OS config directory and is written `0600`, readable
only by you. `linkpilot whoami` shows a masked key and your plan; the full
key is never printed. `linkpilot logout` removes it.

Create a key at <https://uselinkpilot.com/app/api-keys>.

## Commands

| | |
|---|---|
| `secrets create [text]` (or `secret`) | Create a secret link |
| `secrets list` (or `secrets`) | List secret links, metadata only |
| `secrets get <id>` | Show one secret link's status and views, metadata only |
| `secrets reveal <link>` | Open a secret link and print it |
| `secrets revoke <id>` (or `revoke`) | Revoke a secret link |
| `secrets templates` | List the credential templates |
| `links create <url>` (or `shorten`) | Create a short link |
| `links list` (or `links`) | List short links |
| `links upsert <slug> --url <url>` | Create or update the link with this slug |
| `links update <id>` | Change some fields of a link |
| `login` / `logout` / `whoami` | Manage the stored key |

`--json` on any command for machine-readable output.

Requires Node 20+.
