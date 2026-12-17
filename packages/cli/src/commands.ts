/**
 * The commands themselves, kept free of process globals so they can be
 * tested without spawning anything.
 */

import { readFileSync } from "node:fs";
import {
  LinkPilot,
  LinkPilotApiError,
  SecretRevealError,
  SECRET_TEMPLATES,
  SECRET_TEMPLATE_IDS,
  getSecretTemplate,
  crypto as lpCrypto,
  type AllowedRecipient,
  type CreatedSecret,
  type FieldValues,
  type MaskedAllowedRecipient,
  type SecretSummary,
  type ParsedTemplate,
  type SecretTemplateId,
  type UpdateLinkInput,
} from "@uselinkpilot/sdk";
import {
  API_KEY_PREFIX,
  clearStored,
  configPath,
  ENV_VAR,
  maskKey,
  resolveKey,
  writeStored,
} from "./credentials.js";
import { flagNumber, flagString, parseTtl, type ParsedArgs } from "./args.js";
import { promptHidden, promptVisible, readAllStdin, resolveSecret } from "./input.js";

export interface Ctx {
  argv: ParsedArgs;
  env: NodeJS.ProcessEnv;
  out: (s: string) => void;
  err: (s: string) => void;
  /** Injected in tests. */
  makeClient?: (opts: { apiKey?: string; baseUrl?: string }) => LinkPilot;
  stdin?: NodeJS.ReadStream;
  interactive?: boolean;
  /** Injected in tests. Defaults to a terminal prompt on stdin. */
  prompt?: (question: string, opts: { hidden: boolean }) => Promise<string>;
  /** Injected in tests. Defaults to reading the file as UTF-8. */
  readFile?: (path: string) => string;
}

export const HELP = `linkpilot — short links and end-to-end encrypted secrets

USAGE
  linkpilot <command> [options]

COMMANDS
  secrets create [text]       Create a secret link. Prefer stdin (see below).
                              "linkpilot secret" is the same command.
  secrets list                List your secret links (metadata only).
  secrets get <id>            Show one secret link's status and views
                              (metadata only). Spends no view.
  secrets reveal <link>       Open a secret link and print it. Spends a view.
  secrets revoke <id>         Revoke a secret link.
  secrets templates           List the credential templates and their fields.
  links create <url>          Create a short link ("linkpilot shorten").
  links list                  List your short links.
  links upsert <slug> --url <url>
                              Create the link with this slug, or update it.
  links update <id> [...]     Change some fields of a link.
  login                       Store an API key for this machine.
  logout                      Remove the stored API key.
  whoami                      Show the plan, limits and usage for the key.

SECRETS ARE ENCRYPTED HERE, NOT ON THE SERVER
  The key is generated in this process, put in the "#" part of the link, and
  never sent. LinkPilot cannot read your secret and cannot recover it. If you
  lose the printed link, it is gone.

  Pass the secret on STDIN where you can. An argument ends up in your shell
  history and in the process list:
      echo 'hunter2' | linkpilot secret
      linkpilot secret < secret.txt
      linkpilot secret                 # prompts, input hidden

SECRET OPTIONS
  --ttl <dur>            Lifetime: 3600, 30m, 2h, 7d. Default: server default.
  --max-views <n>        Views before it is destroyed, 1 to 10, or "unlimited".
                         Default: 1.
  --no-burn              Same as --max-views unlimited.
  --passphrase <s>       Second factor. Folded into the key; only a hash is sent.
  --template <id>        Labelled fields instead of free text (see
                         "secrets templates"). In a terminal you are asked for
                         each field. Otherwise pass them:
  --field <key=value>    One template field. Repeat for each. key=- reads the
                         value from stdin, which keeps it out of shell history.
  --field-file <key=path>
                         Read one template field from a file (an SSH key).
  --allowed-email <address>
                         Only this address can open the secret. The reader
                         gets a 6-digit code by email first. Pro and above.
  --allowed-domain <domain>
                         Only addresses at this domain (client.com) can open
                         it. Use one of the two, not both.

REVEAL OPTIONS
  --passphrase <s>       If the secret has one. Asked for in a terminal.
  --email <address>      If the sender limited the secret to an address or a
                         domain, a code is emailed there. In a terminal you
                         are asked for it, then for the code.
  --challenge <id> --code <code>
                         Outside a terminal: run once with --email, which
                         prints a challenge id and exits with code 2, then
                         again with the challenge id and the emailed code.

LINK OPTIONS
  --slug, --domain <host>, --title <text>, --tags a,b
  --url <url>            Destination (upsert, update).
  --status active|paused (update)
  --expires-at <iso>     When the link stops working; "never" removes it.
  --start-at <iso>       When the link goes live (create, upsert, update). It
                         must be in the future. Before it, visitors see a
                         holding page. "now" makes the link live now; on
                         upsert, leaving it out keeps the current time.
  --idempotency-key <k>  Safe retries for upsert and update: a repeat with the
                         same key and body within 24 hours writes nothing new.
  Clear a title with --title= and the tags with --tags=.

GENERAL OPTIONS
  --json                 Machine-readable output.
  --quiet                Print only the resulting URL.
  --key <lp_live_…>      Use this key instead of the stored one.
  --help, --version

AUTHENTICATION
  ${ENV_VAR} wins over the stored key, which is what CI should use.
`;

function client(ctx: Ctx, opts: { requireKey: boolean }): LinkPilot {
  const resolved = resolveKey(flagString(ctx.argv.flags, "key"), ctx.env);
  if (opts.requireKey && !resolved) {
    throw new Error(
      `No API key. Run "linkpilot login", or set ${ENV_VAR}. Create a key at https://uselinkpilot.com/app/api-keys`,
    );
  }
  const baseUrl = flagString(ctx.argv.flags, "base-url") ?? resolved?.baseUrl;
  const make = ctx.makeClient ?? ((o) => new LinkPilot(o));
  return make({ apiKey: resolved?.apiKey, baseUrl });
}

function emit(ctx: Ctx, human: string, data: unknown): void {
  if (ctx.argv.flags.json) ctx.out(JSON.stringify(data, null, 2));
  else ctx.out(human);
}

/** The same context with the subcommand word removed from the positionals. */
function shifted(ctx: Ctx): Ctx {
  return { ...ctx, argv: { ...ctx.argv, positional: ctx.argv.positional.slice(1) } };
}

function stdinOf(ctx: Ctx): NodeJS.ReadStream {
  return ctx.stdin ?? process.stdin;
}

/** True when we may ask the user something. */
function canPrompt(ctx: Ctx): boolean {
  return ctx.interactive !== false && !!stdinOf(ctx).isTTY;
}

function ask(ctx: Ctx, question: string, hidden: boolean): Promise<string> {
  if (ctx.prompt) return ctx.prompt(question, { hidden });
  return hidden ? promptHidden(question, stdinOf(ctx)) : promptVisible(question, stdinOf(ctx));
}

function readFileText(ctx: Ctx, path: string): string {
  return ctx.readFile ? ctx.readFile(path) : readFileSync(path, "utf8");
}

function parseMaxViews(raw: string | undefined): number | "unlimited" | undefined {
  if (raw === undefined) return undefined;
  const v = raw.trim().toLowerCase();
  if (v === "unlimited") return "unlimited";
  if (!/^\d+$/.test(v)) throw new Error('--max-views must be a number from 1 to 10, or "unlimited".');
  return Number(v);
}

/** `key=value` → [key, value]. */
function splitPair(raw: string, flag: string): [string, string] {
  const eq = raw.indexOf("=");
  if (eq <= 0) throw new Error(`--${flag} must look like key=value.`);
  return [raw.slice(0, eq), raw.slice(eq + 1)];
}

const SENSITIVE_TYPES = new Set(["password"]);

/**
 * Template field values from --field, --field-file and, in a terminal,
 * prompts for whatever is still missing. Validation itself is the SDK's
 * (buildTemplatePayload), so the CLI and the SDK reject the same things.
 */
async function collectTemplateFields(ctx: Ctx, templateId: SecretTemplateId): Promise<FieldValues> {
  const template = getSecretTemplate(templateId)!;
  const values: FieldValues = {};
  let usedStdin = false;
  const leaked: string[] = [];

  for (const raw of ctx.argv.multi?.field ?? []) {
    const [key, value] = splitPair(raw, "field");
    if (value === "-") {
      if (usedStdin) throw new Error("Only one --field can read from stdin.");
      if (stdinOf(ctx).isTTY) throw new Error(`--field ${key}=- reads stdin, but nothing is piped in.`);
      usedStdin = true;
      values[key] = (await readAllStdin(stdinOf(ctx))).replace(/\r?\n$/, "");
      continue;
    }
    values[key] = value;
    const def = template.fields.find((x) => x.key === key);
    if (def && (SENSITIVE_TYPES.has(def.type) || key === "privateKey")) leaked.push(key);
  }
  for (const raw of ctx.argv.multi?.["field-file"] ?? []) {
    const [key, path] = splitPair(raw, "field-file");
    values[key] = readFileText(ctx, path).replace(/\r?\n$/, "");
  }
  if (leaked.length > 0) {
    ctx.err(
      `warning: ${leaked.join(", ")} was passed as a command-line argument, so it is now in your shell history and was visible in the process list. Prefer --field ${leaked[0]}=- with the value piped in, or leave it out to be asked.`,
    );
  }

  if (canPrompt(ctx)) {
    for (const field of template.fields) {
      if (values[field.key] !== undefined) continue;
      const suffix = field.required ? "" : " (optional, Enter to skip)";
      for (let attempt = 0; attempt < 3; attempt++) {
        let answer: string;
        if (field.key === "privateKey") {
          const path = (await ask(ctx, `${field.label}: path to the key file${suffix}: `, false)).trim();
          answer = path ? readFileText(ctx, path).replace(/\r?\n$/, "") : "";
        } else {
          const hidden = SENSITIVE_TYPES.has(field.type);
          answer = await ask(ctx, `${field.label}${hidden ? " (input hidden)" : ""}${suffix}: `, hidden);
        }
        if (answer.trim() !== "" || !field.required) {
          if (answer.trim() !== "") values[field.key] = answer;
          break;
        }
        ctx.err(`${field.label} is required.`);
      }
    }
  }
  return values;
}

/** --allowed-email / --allowed-domain → the SDK's allowedRecipient. */
function parseAllowedRecipient(ctx: Ctx): AllowedRecipient | undefined {
  const flags = ctx.argv.flags;
  for (const name of ["allowed-email", "allowed-domain"]) {
    if (flags[name] === true) throw new Error(`--${name} needs a value.`);
  }
  const email = flagString(flags, "allowed-email");
  const domain = flagString(flags, "allowed-domain");
  if (email !== undefined && domain !== undefined) {
    throw new Error("Pass --allowed-email or --allowed-domain, not both.");
  }
  if (email !== undefined) return { email };
  if (domain !== undefined) return { domain };
  return undefined;
}

function describeRecipient(r: MaskedAllowedRecipient | null | undefined): string {
  if (!r) return "";
  return "email" in r ? r.email : `anyone at ${r.domain}`;
}

function describeViews(maxViews: number | null): string {
  if (maxViews === null) return "It stays readable until it expires or is revoked.";
  return maxViews === 1 ? "It self-destructs after one view." : `It self-destructs after ${maxViews} views.`;
}

export async function cmdSecret(ctx: Ctx): Promise<number> {
  const lp = client(ctx, { requireKey: true });
  const flags = ctx.argv.flags;

  const templateRaw = flagString(flags, "template");
  const hasFields = (ctx.argv.multi?.field?.length ?? 0) > 0 || (ctx.argv.multi?.["field-file"]?.length ?? 0) > 0;
  if (hasFields && !templateRaw) throw new Error("--field needs --template. See: linkpilot secrets templates");

  const common = {
    passphrase: flagString(flags, "passphrase"),
    ttlSeconds: parseTtl(flagString(flags, "ttl")) ?? flagNumber(flags, "ttl-seconds"),
    maxViews: parseMaxViews(flagString(flags, "max-views")),
    burnAfterRead: flags["no-burn"] ? false : undefined,
    allowedRecipient: parseAllowedRecipient(ctx),
  };

  let created: CreatedSecret;
  if (templateRaw) {
    if (!(SECRET_TEMPLATE_IDS as readonly string[]).includes(templateRaw)) {
      throw new Error(`Unknown template "${templateRaw}". Use one of: ${SECRET_TEMPLATE_IDS.join(", ")}.`);
    }
    if (ctx.argv.positional.length > 0) {
      throw new Error("With --template, pass the values with --field key=value, not as text.");
    }
    const templateId = templateRaw as SecretTemplateId;
    const fields = await collectTemplateFields(ctx, templateId);
    created = await lp.secrets.create({ ...common, template: templateId, fields });
  } else {
    const input = await resolveSecret({
      argument: ctx.argv.positional.join(" ") || undefined,
      stdin: ctx.stdin,
      interactive: ctx.interactive,
    });
    if (input.warning) ctx.err(`warning: ${input.warning}`);
    created = await lp.secrets.create({ ...common, secret: input.value });
  }

  if (flags.quiet) {
    ctx.out(created.shareUrl);
    return 0;
  }

  emit(
    ctx,
    [
      created.shareUrl,
      "",
      "This link contains the decryption key. It is the only copy: LinkPilot",
      "cannot read the secret and cannot recover it if the link is lost.",
      describeViews(created.maxViews),
      ...(created.allowedRecipient
        ? [`Only ${describeRecipient(created.allowedRecipient)} can open it, after confirming a code sent by email.`]
        : []),
    ].join("\n"),
    {
      id: created.id,
      share_url: created.shareUrl,
      secret_url: created.secretUrl,
      expires_at: created.expiresAt,
      burn_after_read: created.burnAfterRead,
      max_views: created.maxViews,
      views_used: created.viewsUsed,
      template: created.template,
      allowed_recipient: created.allowedRecipient,
    },
  );
  return 0;
}

export async function cmdShorten(ctx: Ctx): Promise<number> {
  const url = ctx.argv.positional[0];
  if (!url) throw new Error("Usage: linkpilot links create <url> [--slug s] [--domain host] [--title t] [--tags a,b] [--start-at iso]");
  const startAt = parseWhen(flagString(ctx.argv.flags, "start-at"), "start-at", "now");
  const lp = client(ctx, { requireKey: true });

  const link = await lp.links.create({
    url,
    slug: flagString(ctx.argv.flags, "slug"),
    domain: flagString(ctx.argv.flags, "domain"),
    title: flagString(ctx.argv.flags, "title"),
    tags: parseTags(flagString(ctx.argv.flags, "tags")),
    ...(startAt !== undefined ? { startAt } : {}),
  });

  if (ctx.argv.flags.quiet) ctx.out(link.short_url);
  else emit(ctx, link.short_url, link);
  return 0;
}

function parseTags(raw: string | undefined): string[] | undefined {
  if (raw === undefined) return undefined;
  return raw.split(",").map((t) => t.trim()).filter(Boolean);
}

/** An ISO timestamp, or null for the given "clear" word. */
function parseWhen(raw: string | undefined, flag: string, clearWord: string): string | null | undefined {
  if (raw === undefined) return undefined;
  if (raw.trim().toLowerCase() === clearWord) return null;
  const d = new Date(raw);
  if (Number.isNaN(d.getTime()) || !/^\d{4}-\d{2}-\d{2}/.test(raw.trim())) {
    throw new Error(`--${flag} must be an ISO 8601 time such as 2027-01-04T09:00:00Z, or "${clearWord}".`);
  }
  return d.toISOString();
}

export async function cmdLinksList(ctx: Ctx): Promise<number> {
  const lp = client(ctx, { requireKey: true });
  const page = await lp.links.list({ limit: flagNumber(ctx.argv.flags, "limit") ?? 20 });
  emit(
    ctx,
    page.data.length === 0
      ? "No links yet."
      : page.data
          .map((l) => {
            const extra = [l.status && l.status !== "active" ? l.status : "", l.start_at ? `live from ${l.start_at}` : ""]
              .filter(Boolean)
              .join(", ");
            return `${l.short_url}  ${l.total_clicks} clicks  ${l.url}${extra ? `  (${extra})` : ""}`;
          })
          .join("\n"),
    page,
  );
  return 0;
}

export async function cmdLinksUpsert(ctx: Ctx): Promise<number> {
  const slug = ctx.argv.positional[0];
  const flags = ctx.argv.flags;
  const url = flagString(flags, "url");
  if (!slug || !url) throw new Error("Usage: linkpilot links upsert <slug> --url <url> [--domain host] [--title t] [--tags a,b] [--start-at iso] [--idempotency-key k]");
  const startAt = parseWhen(flagString(flags, "start-at"), "start-at", "now");
  const idempotencyKey = flagString(flags, "idempotency-key");
  const lp = client(ctx, { requireKey: true });

  const result = await lp.links.upsert(
    slug,
    {
      url,
      domain: flagString(flags, "domain"),
      title: flagString(flags, "title"),
      tags: parseTags(flagString(flags, "tags")),
      // Left out, an existing link keeps its go-live time; "now" (null) clears it.
      ...(startAt !== undefined ? { startAt } : {}),
    },
    { idempotencyKey },
  );
  const link = result.link;

  if (flags.quiet) {
    ctx.out(link.short_url);
    return 0;
  }
  const what = `${result.created ? "created" : "updated"}${result.replayed ? ", replayed from an earlier request" : ""}`;
  emit(ctx, `${link.short_url}  (${what})`, { created: result.created, replayed: result.replayed, link });
  return 0;
}

export async function cmdLinksUpdate(ctx: Ctx): Promise<number> {
  const id = ctx.argv.positional[0];
  if (!id) throw new Error("Usage: linkpilot links update <id> [--url u] [--title t] [--tags a,b] [--status active|paused] [--expires-at iso|never] [--start-at iso|now]");
  const flags = ctx.argv.flags;
  const changes: UpdateLinkInput = {};
  const url = flagString(flags, "url");
  if (url !== undefined) changes.url = url;
  if (flags.title !== undefined) {
    const t = flagString(flags, "title");
    changes.title = t === undefined || t === "" ? null : t;
  }
  if (flags.tags !== undefined) changes.tags = parseTags(flagString(flags, "tags") ?? "") ?? [];
  const status = flagString(flags, "status");
  if (status !== undefined) {
    if (status !== "active" && status !== "paused") throw new Error('--status must be "active" or "paused".');
    changes.status = status;
  }
  const expiresAt = parseWhen(flagString(flags, "expires-at"), "expires-at", "never");
  if (expiresAt !== undefined) changes.expiresAt = expiresAt;
  const startAt = parseWhen(flagString(flags, "start-at"), "start-at", "now");
  if (startAt !== undefined) changes.startAt = startAt;
  if (Object.keys(changes).length === 0) {
    throw new Error("Nothing to change. Pass at least one of --url, --title, --tags, --status, --expires-at, --start-at.");
  }

  const link = await client(ctx, { requireKey: true }).links.update(id, changes, {
    idempotencyKey: flagString(flags, "idempotency-key"),
  });
  if (flags.quiet) ctx.out(link.short_url);
  else emit(ctx, `Updated ${link.short_url}`, link);
  return 0;
}

export async function cmdLinks(ctx: Ctx): Promise<number> {
  const sub = ctx.argv.positional[0];
  switch (sub) {
    case undefined:
    case "list":
      return cmdLinksList(shifted(ctx));
    case "create":
      return cmdShorten(shifted(ctx));
    case "upsert":
      return cmdLinksUpsert(shifted(ctx));
    case "update":
      return cmdLinksUpdate(shifted(ctx));
    default:
      throw new Error(`Unknown links command "${sub}". Use: list, create, upsert, update.`);
  }
}

export async function cmdSecretsList(ctx: Ctx): Promise<number> {
  const lp = client(ctx, { requireKey: true });
  const page = await lp.secrets.list({ limit: flagNumber(ctx.argv.flags, "limit") ?? 20 });
  emit(
    ctx,
    page.data.length === 0
      ? "No secret links yet."
      : [
          "Metadata only — no route returns a payload, and the key was never sent.",
          ...page.data.map((s) => {
            const used = s.views_used ?? s.view_count;
            const limit = s.max_views !== undefined ? s.max_views : s.burn_after_views;
            const views = limit === null ? `${used} views` : `${used} of ${limit} views`;
            const kind = s.template ? `  ${getSecretTemplate(s.template)?.label ?? s.template}` : "";
            const who = s.allowed_recipient ? `  for ${describeRecipient(s.allowed_recipient)}` : "";
            return `${s.id}  ${s.status.padEnd(8)}  ${views}  ${s.secret_url}${kind}${who}`;
          }),
        ].join("\n"),
    page,
  );
  return 0;
}

function secretDetails(s: SecretSummary): string {
  const used = s.views_used ?? s.view_count;
  const limit = s.max_views !== undefined ? s.max_views : s.burn_after_views;
  const rows: Array<[string, string]> = [
    ["id", s.id],
    ["status", s.status],
    ["views", limit === null ? `${used} (no view limit)` : `${used} of ${limit}`],
    ["link", `${s.secret_url}  (no key: this cannot open the secret)`],
    ["expires", s.expires_at ?? "never"],
    ["passphrase", s.passphrase_protected ? "yes" : "no"],
  ];
  if (s.template) rows.push(["template", getSecretTemplate(s.template)?.label ?? s.template]);
  rows.push(["recipient", s.allowed_recipient ? describeRecipient(s.allowed_recipient) : "anyone with the link"]);
  rows.push(["created", s.created_at]);
  return rows.map(([k, v]) => `${k.padEnd(11)}${v}`).join("\n");
}

export async function cmdSecretsGet(ctx: Ctx): Promise<number> {
  const id = ctx.argv.positional[0];
  if (!id) throw new Error("Usage: linkpilot secrets get <secret id>");
  const s = await client(ctx, { requireKey: true }).secrets.get(id);
  emit(ctx, secretDetails(s), s);
  return 0;
}

export async function cmdTemplates(ctx: Ctx): Promise<number> {
  emit(
    ctx,
    SECRET_TEMPLATES.map(
      (t) => `${t.id.padEnd(17)} ${t.label}\n${" ".repeat(18)}${t.fields.map((x) => `${x.key}${x.required ? "*" : ""}`).join(", ")}`,
    )
      .concat("", "* required. Example: linkpilot secret --template wifi --field ssid=home --field password=-")
      .join("\n"),
    SECRET_TEMPLATES,
  );
  return 0;
}

function templateAsText(t: ParsedTemplate): string {
  return t.fields.map((x) => (x.value.includes("\n") ? `${x.label}:\n${x.value}` : `${x.label}: ${x.value}`)).join("\n");
}

const SUPPRESS = Symbol("suppress");

/** The verification token, or SUPPRESS when a code was sent and the user must run again. */
async function verifyRecipient(
  ctx: Ctx,
  lp: LinkPilot,
  link: string,
  hint: string | null,
): Promise<string | typeof SUPPRESS> {
  const flags = ctx.argv.flags;
  const challenge = flagString(flags, "challenge");
  const code = flagString(flags, "code");
  if (challenge && code) return (await lp.secrets.verifyCode(link, challenge, code)).verificationToken;

  const rule = hint ? ` (${hint})` : "";
  let email = flagString(flags, "email");
  if (!email) {
    if (!canPrompt(ctx)) {
      throw new Error(
        `The sender limited this secret to certain recipients${rule}. Run again with --email <your address>; a code will be emailed to you.`,
      );
    }
    email = (await ask(ctx, `The sender limited this secret to certain recipients${rule}.\nYour email address: `, false)).trim();
  }
  const started = await lp.secrets.verifyStart(link, email);

  if (!canPrompt(ctx)) {
    ctx.err(
      `A code was sent to ${email}. It is valid for ${Math.round(started.expiresIn / 60)} minutes. Run the same command again with --challenge ${started.challengeId} --code <6-digit code>.`,
    );
    if (flags.json) ctx.out(JSON.stringify({ status: "code_sent", challenge_id: started.challengeId, expires_in: started.expiresIn }, null, 2));
    return SUPPRESS;
  }

  ctx.err(`A code was sent to ${email}.`);
  for (;;) {
    const typed = (await ask(ctx, "Code from the email: ", false)).trim();
    try {
      return (await lp.secrets.verifyCode(link, started.challengeId, typed)).verificationToken;
    } catch (e) {
      if (e instanceof SecretRevealError && e.code === "wrong_code" && (e.attemptsLeft ?? 0) > 0) {
        ctx.err(`That code is not right. ${e.attemptsLeft} ${e.attemptsLeft === 1 ? "try" : "tries"} left.`);
        continue;
      }
      throw e;
    }
  }
}

export async function cmdReveal(ctx: Ctx): Promise<number> {
  const link = ctx.argv.positional[0];
  if (!link) throw new Error("Usage: linkpilot secrets reveal <secret link>");
  const flags = ctx.argv.flags;
  // The reveal endpoint takes no API key; a stored key is not required or sent.
  const lp = client(ctx, { requireKey: false });

  const status = await lp.secrets.inspect(link);
  if (status.status !== "active") {
    throw new Error(`This secret is ${status.status} and cannot be opened.`);
  }

  let verification: string | undefined;
  if (status.requiresVerification) {
    const token = await verifyRecipient(ctx, lp, link, status.verificationHint);
    if (token === SUPPRESS) return 2;
    verification = token;
  }

  let passphrase = flagString(flags, "passphrase");
  if (status.needsPassphrase && passphrase === undefined) {
    if (!canPrompt(ctx)) throw new Error("This secret needs a passphrase. Pass --passphrase.");
    passphrase = await ask(ctx, "Passphrase (input hidden): ", true);
  }

  if (status.viewsRemaining === 1) ctx.err("note: this is the last view. Opening it destroys the secret.");
  const opened = await lp.secrets.reveal(link, { passphrase, verification });

  emit(ctx, opened.template ? templateAsText(opened.template) : opened.text, {
    text: opened.text,
    template: opened.template,
    is_final_view: opened.isFinalView,
    views_remaining: opened.viewsRemaining,
    attachments: opened.attachments,
  });
  if (opened.attachments.length > 0) {
    ctx.err(`note: this secret has ${opened.attachments.length} attachment(s). Open the link in a browser to download them.`);
  }
  if (opened.isFinalView) ctx.err("note: the secret is now destroyed.");
  return 0;
}

export async function cmdSecrets(ctx: Ctx): Promise<number> {
  const sub = ctx.argv.positional[0];
  switch (sub) {
    case undefined:
    case "list":
      return cmdSecretsList(shifted(ctx));
    case "get":
      return cmdSecretsGet(shifted(ctx));
    case "create":
      return cmdSecret(shifted(ctx));
    case "reveal":
      return cmdReveal(shifted(ctx));
    case "revoke":
      return cmdRevoke(shifted(ctx));
    case "templates":
      return cmdTemplates(shifted(ctx));
    default:
      throw new Error(`Unknown secrets command "${sub}". Use: create, list, get, reveal, revoke, templates.`);
  }
}

export async function cmdRevoke(ctx: Ctx): Promise<number> {
  const id = ctx.argv.positional[0];
  if (!id) throw new Error("Usage: linkpilot secrets revoke <secret id>");
  await client(ctx, { requireKey: true }).secrets.revoke(id);
  emit(ctx, `Revoked ${id}.`, { id, revoked: true });
  return 0;
}

export async function cmdWhoami(ctx: Ctx): Promise<number> {
  const resolved = resolveKey(flagString(ctx.argv.flags, "key"), ctx.env);
  if (!resolved) {
    ctx.err(`Not logged in. Run "linkpilot login" or set ${ENV_VAR}.`);
    return 1;
  }
  const me = await client(ctx, { requireKey: true }).me();
  const cap = (n: number | null) => (n === null ? "unlimited" : String(n));
  emit(
    ctx,
    [
      `key        ${maskKey(resolved.apiKey)}  (from ${resolved.source})`,
      `workspace  ${me.tenant.name}`,
      `plan       ${me.plan.name}`,
      `links      ${me.usage.links} of ${cap(me.limits.max_links)}`,
      `secrets    ${me.usage.secrets} of ${cap(me.limits.max_active_secrets)} active`,
      `domains    ${me.usage.domains} of ${cap(me.limits.max_domains)}`,
      `requests   ${me.rate_limit.remaining} of ${me.rate_limit.limit_per_hour} left this hour`,
    ].join("\n"),
    { key: maskKey(resolved.apiKey), source: resolved.source, ...me },
  );
  return 0;
}

export async function cmdLogin(ctx: Ctx): Promise<number> {
  // Accept --key, else prompt. Never accept it as a positional argument:
  // that would put the key in shell history for no good reason.
  let key = flagString(ctx.argv.flags, "key");
  if (!key) {
    key = (await promptHidden("API key (input hidden): ")).trim();
  }
  if (!key.startsWith(API_KEY_PREFIX)) {
    throw new Error(`That does not look like a LinkPilot key. Keys start with "${API_KEY_PREFIX}".`);
  }

  // Verify before storing, so a typo fails now rather than at first use.
  const make = ctx.makeClient ?? ((o) => new LinkPilot(o));
  const baseUrl = flagString(ctx.argv.flags, "base-url");
  const me = await make({ apiKey: key, baseUrl }).me();

  const path = writeStored({ apiKey: key, baseUrl }, ctx.env);
  emit(
    ctx,
    `Logged in on the ${me.plan.name} plan. Key stored in ${path} (readable only by you).`,
    { ok: true, plan: me.plan, path },
  );
  return 0;
}

export async function cmdLogout(ctx: Ctx): Promise<number> {
  const removed = clearStored(ctx.env);
  emit(
    ctx,
    removed
      ? `Removed ${configPath(ctx.env)}.`
      : "No stored key to remove.",
    { removed },
  );
  if (ctx.env[ENV_VAR]) {
    ctx.err(`note: ${ENV_VAR} is still set in this shell and takes priority.`);
  }
  return 0;
}

const REVEAL_MESSAGES: Record<string, string> = {
  recipient_not_allowed: "That address cannot open this secret. Use the address the sender shared it with.",
  code_expired: "That code has expired or was used up. Run the command again to get a new one.",
  wrong_code: "That code is not right.",
  wrong_passphrase: "Wrong passphrase.",
  passphrase_required: "This secret needs a passphrase. Pass --passphrase.",
  verification_required: "This secret asks you to verify your email address first. Pass --email.",
  burned: "This secret has already been viewed and destroyed.",
  expired: "This secret has expired.",
  revoked: "This secret was revoked by the sender.",
  not_found: "No secret at that link.",
};

export function describeError(e: unknown): string {
  if (e instanceof LinkPilotApiError) {
    if (e.needsUpgrade) return `${e.message}${e.upgradeUrl ? `\nUpgrade: ${e.upgradeUrl}` : ""}`;
    if (e.isDisabled) return "The LinkPilot API is not switched on for this deployment yet.";
    if (e.code === "unauthorized") return "That API key was rejected. Check it, or run \"linkpilot login\" again.";
    if (e.code === "rate_limited") {
      return `Rate limited. Try again in ${e.retryAfterSeconds ?? 60} seconds.`;
    }
    return e.message;
  }
  if (e instanceof SecretRevealError) return REVEAL_MESSAGES[e.code] ?? e.message;
  if (e instanceof lpCrypto.SecretCryptoError && e.code === "decrypt_failed") {
    return "Could not decrypt the secret: the key in the link or the passphrase is wrong.";
  }
  return e instanceof Error ? e.message : String(e);
}
