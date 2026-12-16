/**
 * Typed client for the LinkPilot API v1.
 *
 * The one thing worth reading before using this: **creating a secret returns
 * a URL that the server could not have produced.** LinkPilot never receives
 * the decryption key, so `secrets.create()` encrypts locally, sends only
 * ciphertext, and stitches the key onto the returned URL here. If you log or
 * store anything, store `shareUrl`; `secretUrl` without the fragment opens
 * nothing, for anyone, ever.
 */

import {
  decryptPayload,
  encryptPayload,
  readFragmentKey,
  withKeyFragment,
  ENC_VERSION_V1,
  SecretCryptoError,
  type EncryptResult,
} from "./crypto.js";
import {
  errorFromResponse,
  revealErrorFromResponse,
  LinkPilotApiError,
  SecretRevealError,
} from "./errors.js";
import {
  buildTemplatePayload,
  isSecretTemplateId,
  parseTemplatePayload,
  SECRET_TEMPLATE_IDS,
  type FieldValues,
  type ParsedTemplate,
  type SecretTemplateId,
} from "./templates.js";

export const DEFAULT_BASE_URL = "https://khiydxamyihofmtmgvjz.supabase.co/functions/v1/api-v1";
/** The endpoint the reveal page itself calls. Not part of API v1, and it takes no API key. */
export const DEFAULT_REVEAL_URL = "https://khiydxamyihofmtmgvjz.supabase.co/functions/v1/secret-reveal";
export const API_KEY_PREFIX = "lp_live_";
/** The API's upper bound for `maxViews`. */
export const MAX_VIEWS_LIMIT = 10;
/** Header that carries the token from `secrets.verifyCode` to `secrets.reveal`. */
export const VERIFICATION_HEADER = "x-linkpilot-verification";

export interface ClientOptions {
  /** `lp_live_…`, from https://uselinkpilot.com/app/api-keys. Omit for public routes only. */
  apiKey?: string;
  baseUrl?: string;
  /**
   * The reveal endpoint. Defaults to the `secret-reveal` function next to
   * `baseUrl` when `baseUrl` ends in `/api-v1`, else `DEFAULT_REVEAL_URL`.
   */
  revealUrl?: string;
  /** Defaults to the global `fetch`. Injectable for tests and proxies. */
  fetch?: typeof globalThis.fetch;
  /** Per-request timeout in ms. Default 20000. */
  timeoutMs?: number;
  /** Sent as User-Agent so we can tell clients apart in logs. */
  userAgent?: string;
}

/**
 * The shape `GET /me` actually returns, verified against production rather
 * than assumed. `plan` is an OBJECT, not a string: an earlier version of this
 * type said `plan: string` and the CLI duly printed "[object Object]".
 */
export interface Me {
  tenant: { id: string; name: string };
  plan: { slug: string; name: string };
  limits: {
    /** null means unlimited, for every one of these. */
    max_links: number | null;
    max_domains: number | null;
    max_active_secrets: number | null;
    secret_passphrase_enabled: boolean;
    analytics_history_days: number | null;
  };
  usage: { links: number; secrets: number; domains: number };
  /**
   * Worth surfacing rather than discarding: a client that backs off before
   * hitting the limit is better behaved than one that waits for a 429.
   */
  rate_limit: { limit_per_hour: number; remaining: number; reset_at: string };
}

export interface Link {
  id: string;
  short_url: string;
  url: string;
  slug: string;
  /** Custom domain hostname, or null on shrd.link. */
  domain?: string | null;
  title: string | null;
  tags: string[];
  /** `active` or `paused` (and `expired` for a link past its expiry). */
  status?: string;
  total_clicks: number;
  expires_at: string | null;
  /** Scheduled go-live time; null when the link is live. */
  start_at?: string | null;
  created_at: string;
}

export interface CreateLinkInput {
  url: string;
  slug?: string;
  domain?: string;
  title?: string;
  tags?: string[];
  /**
   * When the link goes live; must be in the future (a past time is
   * `400 invalid_request`). Before it, visitors see a holding page instead of
   * the redirect. Omit it, or pass null, for a link that is live now. Sent as
   * `start_at`.
   */
  startAt?: string | Date | null;
}

/** `PUT /links/{slug}`. The slug goes in the path, never in the body. */
export interface UpsertLinkInput {
  url: string;
  /** Hostname of a verified custom domain. Omit for shrd.link. */
  domain?: string;
  /** Omitted on an update = unchanged. */
  title?: string;
  /** Omitted on an update = unchanged. */
  tags?: string[];
  /**
   * When the link goes live; must be in the future. Omitted on an update =
   * unchanged; null makes the link live now. Sent as `start_at`.
   */
  startAt?: string | Date | null;
}

export interface UpsertLinkResult {
  link: Link;
  /** True for 201 (the link was created), false for 200 (it existed). */
  created: boolean;
  /** True when the API returned the stored response for a repeated Idempotency-Key. */
  replayed: boolean;
}

/** `PATCH /links/{id}`. Only the fields you set change; at least one is required. */
export interface UpdateLinkInput {
  url?: string;
  /** null clears the title. */
  title?: string | null;
  /** Replaces the tags; [] clears them. */
  tags?: string[];
  /** A paused link stops redirecting until it is active again. */
  status?: "active" | "paused";
  /** When the link stops working; null removes the expiry. */
  expiresAt?: string | Date | null;
  /**
   * When the link goes live; must be in the future. Before it, visitors see
   * a holding page instead of the redirect. null makes it live now.
   */
  startAt?: string | Date | null;
}

export interface WriteOptions {
  /**
   * Sent as `Idempotency-Key`. A repeat with the same key, method, path and
   * body within 24 hours gets the stored response instead of writing again.
   * The same key with a different body is `409 conflict`. 1-255 visible ASCII
   * characters; a UUID per logical request is the usual choice.
   */
  idempotencyKey?: string;
}

/**
 * Who may open a secret: one address, or anyone at one domain. The reader
 * confirms their address with a 6-digit emailed code before the ciphertext
 * is released. An access check on top of the link, not part of the
 * encryption. Pro and above.
 */
export type AllowedRecipient = { email: string } | { domain: string };

/**
 * `allowed_recipient` as the API returns it: a domain rule as stored, or the
 * address masked to its first character (`{ email: "n***@client.com" }`), so
 * a listing never hands out the full address.
 */
export type MaskedAllowedRecipient = { email: string } | { domain: string };

/**
 * The secret object, as `POST /secrets`, `GET /secrets` and
 * `GET /secrets/{id}` return it. Metadata only: never the payload.
 */
export interface SecretSummary {
  id: string;
  secret_url: string;
  /** `active`, `burned`, `expired` or `revoked`. */
  status: string;
  expires_at: string | null;
  burn_after_read: boolean;
  burn_after_views: number | null;
  /** The view limit (null for none). Same value as `burn_after_views`. */
  max_views: number | null;
  /** Reveals so far. Same value as `view_count`. */
  views_used: number;
  view_count: number;
  passphrase_protected: boolean;
  /** The credential template id, or null for free text. */
  template: string | null;
  /** null when anyone with the link may open it. The address is masked. */
  allowed_recipient: MaskedAllowedRecipient | null;
  created_at: string;
}

export interface CreatedSecret {
  id: string;
  /** WITHOUT the key. Useless on its own. Kept for logging and reconciliation. */
  secretUrl: string;
  /** WITH the key. This is the only thing worth sending to a recipient. */
  shareUrl: string;
  /** The key half, if you need to transport it separately. */
  fragmentKey: string;
  expiresAt: string | null;
  burnAfterRead: boolean;
  /** Reveals before the secret is destroyed; null for no view limit. */
  maxViews: number | null;
  viewsUsed: number;
  /** The template id, when the secret was created from one. */
  template: SecretTemplateId | null;
  /** The recipient rule as the API stored it, address masked; null for anyone with the link. */
  allowedRecipient: MaskedAllowedRecipient | null;
}

export interface CreateSecretInput {
  /**
   * Plaintext. Encrypted here; never sent. Leave it out when you pass
   * `template` and `fields` instead.
   */
  secret?: string;
  /**
   * A credential template id (see `SECRET_TEMPLATES`). Sent in clear as a
   * label so the dashboard can name the secret's kind. With `fields`, the SDK
   * builds the plaintext for you; with `secret`, the secret must already be a
   * payload for this template (see `buildTemplatePayload`).
   */
  template?: SecretTemplateId;
  /** The template's field values. Encrypted with the rest; never sent in clear. */
  fields?: FieldValues;
  /**
   * Pro and above. Mixed into the key AND sent as a salted verifier
   * (`passphrase_hash`, the `v2.` shape in `crypto.ts`) so the server can
   * refuse to hand out the ciphertext at all. The verifier is derived from
   * the same PBKDF2 stretch as the key, so it costs nothing extra and cannot
   * be checked faster than the key can be guessed. The raw passphrase is
   * never transmitted.
   *
   * Normalized to Unicode NFKC before both uses, so a recipient whose
   * keyboard produces the same characters as different bytes can still open
   * the secret. Never trimmed, never case-folded.
   */
  passphrase?: string;
  ttlSeconds?: number;
  /**
   * Reveals before the secret is destroyed, 1 to 10. `null` or `"unlimited"`
   * keeps it readable until it expires or is revoked. Server default: 1.
   */
  maxViews?: number | null | "unlimited";
  /**
   * Older alias for `maxViews`: true means one view, false means no view
   * limit. If you send both they must agree, or the SDK throws before any
   * request is made.
   */
  burnAfterRead?: boolean;
  /**
   * Pro and above. Limit who may open the secret: `{ email: "ana@client.com" }`
   * for one address, or `{ domain: "client.com" }` for anyone at that domain.
   * The reader types their address and gets a 6-digit code by email before
   * the ciphertext is released (see `secrets.verifyStart`). Sent as
   * `allowed_recipient`. A plan without recipient verification answers
   * `403 plan_required` with an `upgradeUrl`.
   */
  allowedRecipient?: AllowedRecipient;
}

/** What `GET` on the reveal endpoint says about a secret, without spending a view. */
export interface SecretStatus {
  /** `active`, `burned`, `expired` or `revoked`. */
  status: string;
  needsPassphrase: boolean;
  /** 1 for client-side encrypted secrets, 0 for legacy plaintext ones. */
  encVersion: number;
  /** null when there is no view limit. */
  viewsRemaining: number | null;
  /** True when the sender limited the secret to an address or a domain. */
  requiresVerification: boolean;
  /** A masked form of the rule, such as `a•••@c•••.com`. The rule itself is never sent. */
  verificationHint: string | null;
  secretType?: string;
  isAnonymous?: boolean;
}

export interface VerificationStarted {
  /** Pass to `verifyCode` with the code from the email. */
  challengeId: string;
  /** Seconds the code is valid for. */
  expiresIn: number;
  maxAttempts: number;
}

export interface VerificationResult {
  /** Pass to `reveal` as `verification`. Bound to this secret. */
  verificationToken: string;
  /** Seconds the token is valid for. */
  expiresIn: number;
}

export interface RevealOptions {
  /** Needed when the secret has one. Checked by the server, then mixed into the key. */
  passphrase?: string;
  /** The token from `verifyCode`, for a secret limited to certain recipients. */
  verification?: string;
  /** The key, when it is not in the URL's `#k=` fragment. */
  fragmentKey?: string;
}

export interface RevealedAttachment {
  id: string;
  file_name: string;
  mime_type: string | null;
  file_size: number | null;
  enc_version?: number;
}

export interface RevealedSecret {
  /** The decrypted plaintext. For a templated secret, the v2 JSON payload. */
  text: string;
  /** The parsed fields when the plaintext is a template payload, else null. */
  template: ParsedTemplate | null;
  /** True when this view destroyed the secret. */
  isFinalView: boolean;
  viewsRemaining: number | null;
  /** Metadata only. The SDK does not download attachments. */
  attachments: RevealedAttachment[];
}

export interface Paged<T> {
  data: T[];
  next_cursor: string | null;
}


const IDEMPOTENCY_KEY_RE = /^[\x21-\x7e]{1,255}$/;
const REVEAL_SLUG_RE = /^[a-z0-9_-]{1,100}$/i;

function checkIdempotencyKey(key: string | undefined): void {
  if (key !== undefined && !IDEMPOTENCY_KEY_RE.test(key)) {
    throw new Error("idempotencyKey must be 1 to 255 visible ASCII characters (no spaces).");
  }
}

function isoOrNull(v: string | Date | null): string | null {
  if (v === null) return null;
  if (v instanceof Date) {
    if (Number.isNaN(v.getTime())) throw new Error("Invalid date.");
    return v.toISOString();
  }
  return v;
}

/**
 * The view limit to send, or undefined to send none. Mirrors the API's rule
 * exactly, so a conflict fails here instead of as a 400.
 */
export function resolveMaxViews(input: Pick<CreateSecretInput, "maxViews" | "burnAfterRead">): number | null | undefined {
  const { maxViews, burnAfterRead } = input;
  if (maxViews === undefined) return undefined;
  let max: number | null;
  if (maxViews === null || maxViews === "unlimited") max = null;
  else if (typeof maxViews === "number" && Number.isInteger(maxViews) && maxViews >= 1 && maxViews <= MAX_VIEWS_LIMIT) {
    max = maxViews;
  } else {
    throw new Error(`maxViews must be a whole number from 1 to ${MAX_VIEWS_LIMIT}, or null or "unlimited" for no view limit.`);
  }
  if (burnAfterRead !== undefined && burnAfterRead !== (max === 1)) {
    throw new Error(
      `burnAfterRead: ${burnAfterRead} conflicts with maxViews: ${max === null ? "unlimited" : max}. ` +
        "burnAfterRead: true means maxViews: 1 and false means no view limit. Send only maxViews.",
    );
  }
  return max;
}

/**
 * The `allowed_recipient` body to send, or undefined to send none. Checks the
 * shape (exactly one of `email` or `domain`, a non-empty string) so a typo
 * fails here instead of after the encryption; the API normalizes and checks
 * the address or domain itself.
 */
function resolveAllowedRecipient(v: AllowedRecipient | undefined): AllowedRecipient | undefined {
  if (v === undefined) return undefined;
  const shape = 'allowedRecipient must be { email: "name@client.com" } or { domain: "client.com" }.';
  if (v === null || typeof v !== "object") throw new Error(shape);
  const keys = Object.keys(v);
  if (keys.length !== 1 || (keys[0] !== "email" && keys[0] !== "domain")) throw new Error(shape);
  const value = (v as Record<string, unknown>)[keys[0]];
  if (typeof value !== "string" || value.trim() === "") throw new Error(shape);
  if (keys[0] === "email" && !value.includes("@")) {
    throw new Error("allowedRecipient.email must be one email address such as name@client.com.");
  }
  if (keys[0] === "domain" && value.replace(/^@/, "").includes("@")) {
    throw new Error("allowedRecipient.domain must be a domain such as client.com. Use email for one address.");
  }
  return keys[0] === "email" ? { email: value.trim() } : { domain: value.trim() };
}

/** The slug and (if present) the key from a share URL, or a bare slug. */
export function parseShareUrl(shareUrlOrSlug: string): { slug: string; fragmentKey: string | null } {
  const raw = shareUrlOrSlug.trim();
  let slug = raw;
  let fragmentKey: string | null = null;
  if (raw.includes("://")) {
    let u: URL;
    try {
      u = new URL(raw);
    } catch {
      throw new Error("That is not a valid secret link.");
    }
    fragmentKey = readFragmentKey(u.hash);
    const parts = u.pathname.split("/").filter(Boolean);
    const s = parts.indexOf("s");
    slug = s >= 0 && parts[s + 1] ? parts[s + 1] : (parts[parts.length - 1] ?? "");
  }
  if (!REVEAL_SLUG_RE.test(slug)) throw new Error("That is not a valid secret link.");
  return { slug, fragmentKey };
}

export class LinkPilot {
  readonly #apiKey?: string;
  readonly #baseUrl: string;
  readonly #revealUrl: string;
  readonly #fetch: typeof globalThis.fetch;
  readonly #timeoutMs: number;
  readonly #userAgent: string;

  constructor(options: ClientOptions = {}) {
    if (options.apiKey !== undefined && !options.apiKey.startsWith(API_KEY_PREFIX)) {
      // Fail here rather than with a confusing 401 three calls later.
      throw new Error(`A LinkPilot API key starts with "${API_KEY_PREFIX}".`);
    }
    this.#apiKey = options.apiKey;
    this.#baseUrl = (options.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.#revealUrl = (
      options.revealUrl ??
      (options.baseUrl !== undefined && /\/api-v1$/.test(this.#baseUrl)
        ? this.#baseUrl.replace(/\/api-v1$/, "/secret-reveal")
        : DEFAULT_REVEAL_URL)
    ).replace(/\/+$/, "");
    // Never store the global fetch itself: calling it later as `this.#fetch()`
    // invokes it with the client as `this`, and Cloudflare Workers reject that
    // ("Illegal invocation: incorrect `this` reference") while Node lets it
    // pass. Every request from a Worker failed before leaving it. The arrow
    // keeps the global binding whatever object the call goes through.
    this.#fetch = options.fetch ?? ((input, init) => globalThis.fetch(input, init));
    this.#timeoutMs = options.timeoutMs ?? 20_000;
    this.#userAgent = options.userAgent ?? "@uselinkpilot/sdk";
  }

  async #send(
    method: string,
    url: URL,
    opts: { body?: unknown; auth: boolean; headers?: Record<string, string> },
  ): Promise<Response> {
    const headers: Record<string, string> = { "User-Agent": this.#userAgent, ...(opts.headers ?? {}) };
    if (opts.auth) headers.Authorization = `Bearer ${this.#apiKey}`;
    if (opts.body !== undefined) headers["Content-Type"] = "application/json";

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.#timeoutMs);
    try {
      return await this.#fetch(url.toString(), {
        method,
        headers,
        body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }
  }

  async #call(
    method: string,
    path: string,
    opts: {
      body?: unknown;
      query?: Record<string, string | number | undefined>;
      auth: boolean;
      headers?: Record<string, string>;
    },
  ): Promise<{ res: Response; data: unknown }> {
    if (opts.auth && !this.#apiKey) {
      throw new Error("This call needs an API key. Construct LinkPilot({ apiKey }).");
    }
    const url = new URL(this.#baseUrl + path);
    for (const [k, v] of Object.entries(opts.query ?? {})) {
      if (v !== undefined) url.searchParams.set(k, String(v));
    }
    const res = await this.#send(method, url, opts);
    if (!res.ok) throw await errorFromResponse(res);
    if (res.status === 204) return { res, data: undefined };
    return { res, data: await res.json() };
  }

  async #request<T>(
    method: string,
    path: string,
    opts: {
      body?: unknown;
      query?: Record<string, string | number | undefined>;
      auth: boolean;
      headers?: Record<string, string>;
    } = { auth: true },
  ): Promise<T> {
    return (await this.#call(method, path, opts)).data as T;
  }

  /** The reveal endpoint: no API key is ever sent there, and its errors have their own shape. */
  async #reveal<T>(
    method: "GET" | "POST",
    opts: { query?: Record<string, string>; body?: unknown; headers?: Record<string, string> },
  ): Promise<T> {
    const url = new URL(this.#revealUrl);
    for (const [k, v] of Object.entries(opts.query ?? {})) url.searchParams.set(k, v);
    const res = await this.#send(method, url, { body: opts.body, auth: false, headers: opts.headers });
    if (!res.ok) throw await revealErrorFromResponse(res);
    return (await res.json()) as T;
  }

  /** Plan, limits and current usage for the key's workspace. */
  me(): Promise<Me> {
    return this.#request<Me>("GET", "/me", { auth: true });
  }

  readonly links = {
    /** Create a short link (`POST /links`). `startAt` schedules its go-live. */
    create: async (input: CreateLinkInput): Promise<Link> => {
      const body: Record<string, unknown> = { url: input.url };
      if (input.slug !== undefined) body.slug = input.slug;
      if (input.domain !== undefined) body.domain = input.domain;
      if (input.title !== undefined) body.title = input.title;
      if (input.tags !== undefined) body.tags = input.tags;
      if (input.startAt !== undefined) body.start_at = isoOrNull(input.startAt);
      return this.#request<Link>("POST", "/links", { body, auth: true });
    },

    /**
     * Create the link with this slug, or update it if this workspace already
     * has it (`PUT /links/{slug}`). The call to use for syncing links from
     * another system or re-running an import.
     *
     * On shrd.link, slugs are shared by every workspace, so one another
     * workspace uses is a `409 conflict`. Fields left out of an update keep
     * their values, `startAt` included; `startAt: null` makes the link live
     * now.
     */
    upsert: async (slug: string, input: UpsertLinkInput, opts: WriteOptions = {}): Promise<UpsertLinkResult> => {
      if ((input as unknown as Record<string, unknown>).slug !== undefined) {
        throw new Error("The slug goes in the first argument of links.upsert, not in the body.");
      }
      checkIdempotencyKey(opts.idempotencyKey);
      const body: Record<string, unknown> = { url: input.url };
      if (input.domain !== undefined) body.domain = input.domain;
      if (input.title !== undefined) body.title = input.title;
      if (input.tags !== undefined) body.tags = input.tags;
      if (input.startAt !== undefined) body.start_at = isoOrNull(input.startAt);
      const { res, data } = await this.#call("PUT", `/links/${encodeURIComponent(slug)}`, {
        body,
        auth: true,
        headers: opts.idempotencyKey ? { "Idempotency-Key": opts.idempotencyKey } : undefined,
      });
      return {
        link: data as Link,
        created: res.status === 201,
        replayed: res.headers.get("idempotent-replayed") === "true",
      };
    },

    /** Change only the fields you pass (`PATCH /links/{id}`). */
    update: async (id: string, input: UpdateLinkInput, opts: WriteOptions = {}): Promise<Link> => {
      checkIdempotencyKey(opts.idempotencyKey);
      const body: Record<string, unknown> = {};
      if (input.url !== undefined) body.url = input.url;
      if (input.title !== undefined) body.title = input.title;
      if (input.tags !== undefined) body.tags = input.tags;
      if (input.status !== undefined) body.status = input.status;
      if (input.expiresAt !== undefined) body.expires_at = isoOrNull(input.expiresAt);
      if (input.startAt !== undefined) body.start_at = isoOrNull(input.startAt);
      if (Object.keys(body).length === 0) throw new Error("links.update needs at least one field to change.");
      return this.#request<Link>("PATCH", `/links/${encodeURIComponent(id)}`, {
        body,
        auth: true,
        headers: opts.idempotencyKey ? { "Idempotency-Key": opts.idempotencyKey } : undefined,
      });
    },

    list: (opts: { limit?: number; cursor?: string } = {}): Promise<Paged<Link>> =>
      this.#request<Paged<Link>>("GET", "/links", { query: opts, auth: true }),

    get: (id: string): Promise<Link> =>
      this.#request<Link>("GET", `/links/${encodeURIComponent(id)}`, { auth: true }),

    delete: (id: string): Promise<void> =>
      this.#request<void>("DELETE", `/links/${encodeURIComponent(id)}`, { auth: true }),
  };

  readonly secrets = {
    /**
     * Encrypt locally, store the ciphertext, and return a link that works.
     *
     * The key exists only in this process until it is put in `shareUrl`.
     * There is no recovery path: if the share URL is lost the secret is gone,
     * including for LinkPilot.
     *
     * Every input check (view limit, alias conflict, template fields, the
     * shape of `allowedRecipient`) runs
     * before anything is encrypted or sent.
     */
    create: async (input: CreateSecretInput): Promise<CreatedSecret> => {
      const maxViews = resolveMaxViews(input);
      const allowedRecipient = resolveAllowedRecipient(input.allowedRecipient);

      let plaintext: string;
      if (input.template !== undefined && !isSecretTemplateId(input.template)) {
        throw new Error(`Unknown secret template "${String(input.template)}". Use one of: ${SECRET_TEMPLATE_IDS.join(", ")}.`);
      }
      if (input.fields !== undefined) {
        if (input.template === undefined) throw new Error("fields needs a template.");
        if (input.secret !== undefined) throw new Error("Pass either secret or fields, not both.");
        plaintext = buildTemplatePayload(input.template, input.fields);
      } else {
        if (typeof input.secret !== "string") throw new Error("secrets.create needs a secret, or a template with fields.");
        plaintext = input.secret;
        if (input.template !== undefined) {
          const parsed = parseTemplatePayload(plaintext);
          if (!parsed || parsed.template !== input.template) {
            throw new Error(
              `template is "${input.template}" but the secret is not a payload for it. Pass fields instead, or build the secret with buildTemplatePayload.`,
            );
          }
        }
      }

      const sealed: EncryptResult = await encryptPayload(plaintext, input.passphrase);

      const body: Record<string, unknown> = {
        ciphertext: sealed.stored,
        enc_version: ENC_VERSION_V1,
      };
      if (input.ttlSeconds !== undefined) body.ttl_seconds = input.ttlSeconds;
      if (maxViews !== undefined) body.max_views = maxViews;
      if (input.burnAfterRead !== undefined) body.burn_after_read = input.burnAfterRead;
      if (input.template !== undefined) body.template = input.template;
      if (allowedRecipient !== undefined) body.allowed_recipient = allowedRecipient;
      if (sealed.passphraseVerifier !== undefined) {
        // The verifier, never the passphrase itself: it is half of the key.
        // `encryptPayload` derives it from the same NFKC form and the same
        // PBKDF2 stretch as the key, so the access check and the key agree
        // on which bytes "the passphrase" is, and the server holds nothing
        // it could check faster than the key can be guessed.
        body.passphrase_hash = sealed.passphraseVerifier;
      }

      const res = await this.#request<{
        id: string;
        secret_url: string;
        expires_at: string | null;
        burn_after_read: boolean;
        max_views?: number | null;
        views_used?: number;
        template?: string | null;
        allowed_recipient?: MaskedAllowedRecipient | null;
      }>("POST", "/secrets", { body, auth: true });

      return {
        id: res.id,
        secretUrl: res.secret_url,
        shareUrl: withKeyFragment(res.secret_url, sealed.fragmentKey),
        fragmentKey: sealed.fragmentKey,
        expiresAt: res.expires_at,
        burnAfterRead: res.burn_after_read,
        // A server from before max_views answers without it.
        maxViews: res.max_views !== undefined ? res.max_views : res.burn_after_read ? 1 : null,
        viewsUsed: res.views_used ?? 0,
        template: isSecretTemplateId(res.template) ? res.template : (input.template ?? null),
        allowedRecipient: res.allowed_recipient ?? null,
      };
    },

    /** Metadata only. No route returns a payload or a ciphertext. */
    list: (opts: { limit?: number; cursor?: string } = {}): Promise<Paged<SecretSummary>> =>
      this.#request<Paged<SecretSummary>>("GET", "/secrets", { query: opts, auth: true }),

    /**
     * One secret's metadata (`GET /secrets/{id}`), for checking whether it
     * has been opened (`views_used`, `status`). Never the payload. A secret
     * outside this key's workspace is `404 not_found`.
     */
    get: (id: string): Promise<SecretSummary> =>
      this.#request<SecretSummary>("GET", `/secrets/${encodeURIComponent(id)}`, { auth: true }),

    revoke: (id: string): Promise<void> =>
      this.#request<void>("DELETE", `/secrets/${encodeURIComponent(id)}`, { auth: true }),

    /**
     * Look at a secret without spending a view: its status, whether it needs
     * a passphrase, and whether the recipient must verify an email first.
     * Takes the share URL (or just the slug). No API key needed.
     */
    inspect: async (shareUrlOrSlug: string): Promise<SecretStatus> => {
      const { slug } = parseShareUrl(shareUrlOrSlug);
      const r = await this.#reveal<{
        status: string;
        needs_passphrase?: boolean;
        enc_version?: number;
        views_remaining?: number | null;
        requires_verification?: boolean;
        verification_hint?: string | null;
        secret_type?: string;
        is_anonymous?: boolean;
      }>("GET", { query: { slug } });
      return {
        status: r.status,
        needsPassphrase: !!r.needs_passphrase,
        encVersion: r.enc_version ?? 0,
        viewsRemaining: r.views_remaining ?? null,
        requiresVerification: !!r.requires_verification,
        verificationHint: r.verification_hint ?? null,
        secretType: r.secret_type,
        isAnonymous: r.is_anonymous,
      };
    },

    /**
     * Ask for a 6-digit code at an address the sender allowed. The server
     * checks the address against the rule (403 `recipient_not_allowed` if it
     * does not match) and emails the code. Pass the returned `challengeId`
     * to `verifyCode`.
     */
    verifyStart: async (
      shareUrlOrSlug: string,
      email: string,
      opts: { locale?: string } = {},
    ): Promise<VerificationStarted> => {
      const { slug } = parseShareUrl(shareUrlOrSlug);
      const body: Record<string, unknown> = { action: "verify_start", slug, email };
      if (opts.locale !== undefined) body.locale = opts.locale;
      const r = await this.#reveal<{ challenge_id: string; expires_in: number; max_attempts: number }>("POST", { body });
      return { challengeId: r.challenge_id, expiresIn: r.expires_in, maxAttempts: r.max_attempts };
    },

    /**
     * Trade the emailed code for a verification token. A wrong code throws
     * `SecretRevealError` with code `wrong_code` and `attemptsLeft`; a used-up
     * or expired challenge throws `code_expired` (start again).
     */
    verifyCode: async (shareUrlOrSlug: string, challengeId: string, code: string): Promise<VerificationResult> => {
      const { slug } = parseShareUrl(shareUrlOrSlug);
      const r = await this.#reveal<{ verification_token: string; expires_in: number }>("POST", {
        body: { action: "verify_code", slug, challenge_id: challengeId, code: code.replace(/\s+/g, "") },
      });
      return { verificationToken: r.verification_token, expiresIn: r.expires_in };
    },

    /**
     * Open a secret from its share URL and decrypt it here, as the reveal
     * page does. **This spends a view**, and on a one-view secret it destroys
     * it. The key never leaves this process: only the slug, the passphrase
     * (which the server checks) and the verification token are sent.
     *
     * Throws `SecretCryptoError("missing_key")` before any request when the
     * URL has no `#k=` key, so a view is not spent on a link that cannot be
     * decrypted. Throws `SecretRevealError` with code `verification_required`
     * when the sender limited the secret to certain recipients: call
     * `verifyStart` and `verifyCode`, then pass the token as `verification`.
     */
    reveal: async (shareUrl: string, opts: RevealOptions = {}): Promise<RevealedSecret> => {
      const parsed = parseShareUrl(shareUrl);
      const key = opts.fragmentKey ?? parsed.fragmentKey;
      if (!key) {
        throw new SecretCryptoError(
          "missing_key",
          "This link has no key (#k=…). Opening it would spend a view on something that cannot be decrypted.",
        );
      }
      const body: Record<string, unknown> = { slug: parsed.slug };
      if (opts.passphrase !== undefined) body.passphrase = opts.passphrase;
      const r = await this.#reveal<{
        payload: string;
        enc_version?: number;
        is_final_view?: boolean;
        views_remaining?: number | null;
        attachments?: RevealedAttachment[];
      }>("POST", {
        body,
        headers: opts.verification ? { [VERIFICATION_HEADER]: opts.verification } : undefined,
      });
      const text =
        (r.enc_version ?? 0) >= ENC_VERSION_V1 ? await decryptPayload(r.payload, key, opts.passphrase) : r.payload;
      return {
        text,
        template: parseTemplatePayload(text),
        isFinalView: !!r.is_final_view,
        viewsRemaining: r.views_remaining ?? null,
        attachments: r.attachments ?? [],
      };
    },
  };

  /**
   * No-key routes, backed by the same anonymous pool as the website's free
   * tools. They need a Cloudflare Turnstile token, which a headless client
   * cannot mint, so these are for surfaces that can show a human a web page.
   */
  readonly anonymous = {
    createLink: (input: {
      url: string;
      clientId: string;
      turnstileToken: string;
      ttlSeconds?: number;
    }): Promise<{ id: string; short_url: string; expires_at: string | null; claim_token: string }> =>
      this.#request("POST", "/public/links", {
        auth: false,
        body: {
          url: input.url,
          client_id: input.clientId,
          turnstile_token: input.turnstileToken,
          ...(input.ttlSeconds === undefined ? {} : { ttl_seconds: input.ttlSeconds }),
        },
      }),

    createSecret: async (input: {
      secret: string;
      clientId: string;
      turnstileToken: string;
      ttlSeconds?: number;
    }): Promise<CreatedSecret> => {
      // Anonymous secrets never take a passphrase, so always the v1 shape.
      const sealed = await encryptPayload(input.secret);
      const res = await this.#request<{
        id: string;
        secret_url: string;
        expires_at: string | null;
        burn_after_read: boolean;
        max_views?: number | null;
        views_used?: number;
      }>("POST", "/public/secrets", {
        auth: false,
        body: {
          ciphertext: sealed.stored,
          enc_version: ENC_VERSION_V1,
          client_id: input.clientId,
          turnstile_token: input.turnstileToken,
          ...(input.ttlSeconds === undefined ? {} : { ttl_seconds: input.ttlSeconds }),
        },
      });
      return {
        id: res.id,
        secretUrl: res.secret_url,
        shareUrl: withKeyFragment(res.secret_url, sealed.fragmentKey),
        fragmentKey: sealed.fragmentKey,
        expiresAt: res.expires_at,
        burnAfterRead: res.burn_after_read,
        maxViews: res.max_views !== undefined ? res.max_views : res.burn_after_read ? 1 : null,
        viewsUsed: res.views_used ?? 0,
        template: null,
        allowedRecipient: null,
      };
    },
  };
}

export { LinkPilotApiError, SecretRevealError };
