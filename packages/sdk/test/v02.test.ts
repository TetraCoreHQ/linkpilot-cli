/**
 * 0.2.0 surface: view limits, credential templates, link upsert and patch,
 * and opening a secret with recipient verification. Fake transport only.
 */

import { describe, it, expect } from "vitest";
import {
  LinkPilot,
  LinkPilotApiError,
  SecretRevealError,
  API_KEY_PREFIX,
  DEFAULT_REVEAL_URL,
  SECRET_TEMPLATES,
  SECRET_TEMPLATE_IDS,
  buildTemplatePayload,
  parseTemplatePayload,
  parseShareUrl,
} from "../src/index.js";
import { decryptPayload, encryptPayload, withKeyFragment, SecretCryptoError } from "../src/crypto.js";

const KEY = `${API_KEY_PREFIX}0123456789abcdef0123456789abcdef`;

interface Captured {
  url: string;
  method: string;
  headers: Record<string, string>;
  body?: unknown;
  rawBody?: string;
}

function fakeFetch(
  script: (req: Captured) => { status?: number; body?: unknown; headers?: Record<string, string> },
) {
  const calls: Captured[] = [];
  const fn = (async (input: string | URL, init?: RequestInit) => {
    const raw = typeof init?.body === "string" ? init.body : undefined;
    const captured: Captured = {
      url: String(input),
      method: init?.method ?? "GET",
      headers: (init?.headers ?? {}) as Record<string, string>,
      rawBody: raw,
      body: raw ? JSON.parse(raw) : undefined,
    };
    calls.push(captured);
    const out = script(captured);
    const status = out.status ?? 200;
    return new Response(status === 204 ? null : JSON.stringify(out.body ?? {}), {
      status,
      headers: { "Content-Type": "application/json", ...(out.headers ?? {}) },
    });
  }) as unknown as typeof globalThis.fetch;
  return { fn, calls };
}

const created = (extra: Record<string, unknown> = {}) => ({
  status: 201,
  body: {
    id: "sec_1",
    secret_url: "https://shrd.link/s/abcdefghij",
    expires_at: null,
    burn_after_read: true,
    max_views: 1,
    views_used: 0,
    ...extra,
  },
});

describe("secrets.create: max_views", () => {
  it("sends max_views and maps max_views/views_used back", async () => {
    const f = fakeFetch(() => created({ burn_after_read: false, max_views: 3 }));
    const out = await new LinkPilot({ apiKey: KEY, fetch: f.fn }).secrets.create({ secret: "x", maxViews: 3 });
    const body = f.calls[0].body as Record<string, unknown>;
    expect(body.max_views).toBe(3);
    expect(body.burn_after_read).toBeUndefined();
    expect(out.maxViews).toBe(3);
    expect(out.viewsUsed).toBe(0);
    expect(out.burnAfterRead).toBe(false);
  });

  it('sends null for "unlimited" and for null', async () => {
    for (const v of ["unlimited", null] as const) {
      const f = fakeFetch(() => created({ burn_after_read: false, max_views: null }));
      const out = await new LinkPilot({ apiKey: KEY, fetch: f.fn }).secrets.create({ secret: "x", maxViews: v });
      const body = f.calls[0].body as Record<string, unknown>;
      expect("max_views" in body).toBe(true);
      expect(body.max_views).toBeNull();
      expect(out.maxViews).toBeNull();
    }
  });

  it("rejects a view limit outside 1..10 before any request", async () => {
    const f = fakeFetch(() => created());
    const c = new LinkPilot({ apiKey: KEY, fetch: f.fn });
    for (const v of [0, 11, 2.5, -1]) {
      await expect(c.secrets.create({ secret: "x", maxViews: v })).rejects.toThrow(/1 to 10/);
    }
    expect(f.calls).toHaveLength(0);
  });

  it("throws client-side when burnAfterRead: true conflicts with maxViews: 3", async () => {
    const f = fakeFetch(() => created());
    const c = new LinkPilot({ apiKey: KEY, fetch: f.fn });
    await expect(c.secrets.create({ secret: "x", burnAfterRead: true, maxViews: 3 })).rejects.toThrow(
      /burnAfterRead: true conflicts with maxViews: 3.*Send only maxViews/,
    );
    // The same rule as the API: false means no limit, so false with 1 conflicts too.
    await expect(c.secrets.create({ secret: "x", burnAfterRead: false, maxViews: 1 })).rejects.toThrow(/conflicts/);
    expect(f.calls).toHaveLength(0);
  });

  it("sends both when they agree", async () => {
    const f = fakeFetch(() => created({ burn_after_read: false, max_views: null }));
    const c = new LinkPilot({ apiKey: KEY, fetch: f.fn });
    await c.secrets.create({ secret: "x", burnAfterRead: false, maxViews: "unlimited" });
    await c.secrets.create({ secret: "x", burnAfterRead: true, maxViews: 1 });
    expect(f.calls[0].body).toMatchObject({ burn_after_read: false, max_views: null });
    expect(f.calls[1].body).toMatchObject({ burn_after_read: true, max_views: 1 });
  });

  it("derives maxViews from burn_after_read on a server that predates max_views", async () => {
    const f = fakeFetch(() => ({
      status: 201,
      body: { id: "s", secret_url: "https://shrd.link/s/aaaaaaaaaa", expires_at: null, burn_after_read: true },
    }));
    const out = await new LinkPilot({ apiKey: KEY, fetch: f.fn }).secrets.create({ secret: "x" });
    expect(out.maxViews).toBe(1);
    expect(out.viewsUsed).toBe(0);
    expect(out.template).toBeNull();
  });
});

describe("credential templates", () => {
  it("mirrors the web app's template ids, in order", () => {
    expect(SECRET_TEMPLATE_IDS).toEqual([
      "website_login",
      "hosting",
      "domain_registrar",
      "google_ads",
      "meta_business",
      "database",
      "wifi",
      "ssh_key",
    ]);
    expect(SECRET_TEMPLATES.map((t) => t.id)).toEqual([...SECRET_TEMPLATE_IDS]);
    const db = SECRET_TEMPLATES.find((t) => t.id === "database")!;
    expect(db.fields.map((x) => `${x.key}${x.required ? "*" : ""}`)).toEqual([
      "host*",
      "port",
      "database*",
      "user*",
      "password*",
    ]);
  });

  it("builds the v2 plaintext in template order, trimming all but passwords", () => {
    const text = buildTemplatePayload("website_login", {
      password: "  pass word  ",
      username: "  ana ",
      url: " https://app.example.com ",
      notes: "",
    });
    expect(text).toBe(
      '{"v":2,"template":"website_login","fields":{"url":"https://app.example.com","username":"ana","password":"  pass word  "}}',
    );
  });

  it("refuses missing required fields, bad values and unknown keys", () => {
    expect(() => buildTemplatePayload("website_login", { url: "https://x.com", username: "a" })).toThrow(
      /"password" is required/,
    );
    expect(() => buildTemplatePayload("website_login", { url: "x.com", username: "a", password: "p" })).toThrow(
      /"url" must be a full address/,
    );
    expect(() => buildTemplatePayload("wifi", { ssid: "home", password: "p", pasword: "typo" })).toThrow(
      /"pasword" is not a field/,
    );
    expect(() => buildTemplatePayload("nope" as never, {})).toThrow(/Unknown secret template/);
  });

  it("parses a payload back and falls back to null for free text", () => {
    const parsed = parseTemplatePayload(buildTemplatePayload("wifi", { ssid: "home", password: "p" }));
    expect(parsed?.template).toBe("wifi");
    expect(parsed?.label).toBe("Wi-Fi network");
    expect(parsed?.fields.map((x) => [x.label, x.value])).toEqual([
      ["Network name (SSID)", "home"],
      ["Password", "p"],
    ]);
    expect(parseTemplatePayload("just text")).toBeNull();
    expect(parseTemplatePayload('{"v":2,"template":"unknown","fields":{}}')).toBeNull();
    expect(parseTemplatePayload('{"v":2,"template":"wifi","fields":{"ssid":1}}')).toBeNull();
  });

  it("secrets.create with template + fields encrypts the payload and sends only the id", async () => {
    const f = fakeFetch(() => created({ template: "database" }));
    const out = await new LinkPilot({ apiKey: KEY, fetch: f.fn }).secrets.create({
      template: "database",
      fields: { host: "db.internal", database: "app", user: "svc", password: "PW-UNIQUE-MARKER" },
    });
    const req = f.calls[0];
    const body = req.body as Record<string, unknown>;
    expect(body.template).toBe("database");
    expect(body.fields).toBeUndefined();
    expect(req.rawBody).not.toContain("PW-UNIQUE-MARKER");
    expect(req.rawBody).not.toContain("db.internal");
    const plain = await decryptPayload(String(body.ciphertext), out.fragmentKey);
    expect(parseTemplatePayload(plain)?.fields.find((x) => x.key === "password")?.value).toBe("PW-UNIQUE-MARKER");
    expect(out.template).toBe("database");
  });

  it("accepts a prebuilt payload with a matching template, and refuses a mismatch", async () => {
    const f = fakeFetch(() => created({ template: "wifi" }));
    const c = new LinkPilot({ apiKey: KEY, fetch: f.fn });
    const secret = buildTemplatePayload("wifi", { ssid: "home", password: "p" });
    await c.secrets.create({ secret, template: "wifi" });
    expect((f.calls[0].body as Record<string, unknown>).template).toBe("wifi");
    await expect(c.secrets.create({ secret, template: "ssh_key" })).rejects.toThrow(/not a payload for it/);
    await expect(c.secrets.create({ secret: "plain", template: "wifi" })).rejects.toThrow(/not a payload/);
    await expect(c.secrets.create({ fields: { ssid: "x" } })).rejects.toThrow(/fields needs a template/);
    await expect(c.secrets.create({ template: "bogus" as never, fields: {} })).rejects.toThrow(/Unknown secret template/);
    expect(f.calls).toHaveLength(1);
  });
});

const link = (extra: Record<string, unknown> = {}) => ({
  id: "l1",
  short_url: "https://shrd.link/launch",
  url: "https://example.com",
  slug: "launch",
  domain: null,
  title: null,
  tags: [],
  status: "active",
  total_clicks: 0,
  expires_at: null,
  start_at: null,
  created_at: "2026-12-16T00:00:00.000Z",
  ...extra,
});

describe("links.upsert", () => {
  it("PUTs to /links/{slug} with the Idempotency-Key and reports created/replayed", async () => {
    const f = fakeFetch(() => ({ status: 201, body: link(), headers: { "Idempotent-Replayed": "true" } }));
    const out = await new LinkPilot({ apiKey: KEY, fetch: f.fn }).links.upsert(
      "launch",
      { url: "https://example.com", tags: ["q4"] },
      { idempotencyKey: "4f1c2d6e-0000-4000-8000-000000000001" },
    );
    const req = f.calls[0];
    expect(req.method).toBe("PUT");
    expect(new URL(req.url).pathname.endsWith("/api-v1/links/launch")).toBe(true);
    expect(req.headers["Idempotency-Key"]).toBe("4f1c2d6e-0000-4000-8000-000000000001");
    expect(req.body).toEqual({ url: "https://example.com", tags: ["q4"] });
    expect(out).toMatchObject({ created: true, replayed: true });
    expect(out.link.slug).toBe("launch");
  });

  it("reports an update as created: false and sends no key header by default", async () => {
    const f = fakeFetch(() => ({ status: 200, body: link() }));
    const out = await new LinkPilot({ apiKey: KEY, fetch: f.fn }).links.upsert("launch", { url: "https://e.com" });
    expect(out).toMatchObject({ created: false, replayed: false });
    expect(f.calls[0].headers["Idempotency-Key"]).toBeUndefined();
  });

  it("refuses a slug in the body and a malformed key before any request", async () => {
    const f = fakeFetch(() => ({ body: link() }));
    const c = new LinkPilot({ apiKey: KEY, fetch: f.fn });
    await expect(c.links.upsert("a", { url: "https://e.com", slug: "b" } as never)).rejects.toThrow(/first argument/);
    await expect(c.links.upsert("a", { url: "https://e.com" }, { idempotencyKey: "has space" })).rejects.toThrow(
      /visible ASCII/,
    );
    expect(f.calls).toHaveLength(0);
  });

  it("maps 409 to the conflict code", async () => {
    const f = fakeFetch(() => ({ status: 409, body: { error: { code: "conflict", message: "Slug taken." } } }));
    const err = await new LinkPilot({ apiKey: KEY, fetch: f.fn }).links
      .upsert("launch", { url: "https://e.com" })
      .catch((e) => e);
    expect(err).toBeInstanceOf(LinkPilotApiError);
    expect(err.code).toBe("conflict");
    expect(err.status).toBe(409);
    expect(err.isRetryable).toBe(false);
  });
});

describe("links.update", () => {
  it("PATCHes only the fields given, with dates as ISO strings and null kept", async () => {
    const f = fakeFetch(() => ({ body: link({ start_at: "2027-01-01T09:00:00.000Z" }) }));
    const out = await new LinkPilot({ apiKey: KEY, fetch: f.fn }).links.update(
      "l1",
      { startAt: new Date("2027-01-01T09:00:00Z"), expiresAt: null, title: null, status: "paused" },
      { idempotencyKey: "k1" },
    );
    const req = f.calls[0];
    expect(req.method).toBe("PATCH");
    expect(new URL(req.url).pathname.endsWith("/links/l1")).toBe(true);
    expect(req.body).toEqual({
      title: null,
      status: "paused",
      expires_at: null,
      start_at: "2027-01-01T09:00:00.000Z",
    });
    expect(req.headers["Idempotency-Key"]).toBe("k1");
    expect(out.start_at).toBe("2027-01-01T09:00:00.000Z");
  });

  it("refuses an empty change", async () => {
    const f = fakeFetch(() => ({ body: link() }));
    await expect(new LinkPilot({ apiKey: KEY, fetch: f.fn }).links.update("l1", {})).rejects.toThrow(/at least one/);
    expect(f.calls).toHaveLength(0);
  });
});

describe("opening a secret", () => {
  it("parses share URLs and bare slugs", () => {
    expect(parseShareUrl("https://shrd.link/s/k7m2p9q4wx#k=abc")).toEqual({ slug: "k7m2p9q4wx", fragmentKey: "abc" });
    expect(parseShareUrl("https://go.example.com/s/k7m2p9q4wx")).toEqual({ slug: "k7m2p9q4wx", fragmentKey: null });
    expect(parseShareUrl("k7m2p9q4wx").slug).toBe("k7m2p9q4wx");
    expect(() => parseShareUrl("../etc")).toThrow(/not a valid secret link/);
  });

  it("uses the reveal endpoint next to a custom api-v1 base URL", async () => {
    const f = fakeFetch(() => ({ body: { status: "active" } }));
    await new LinkPilot({ fetch: f.fn, baseUrl: "https://x.supabase.co/functions/v1/api-v1" }).secrets.inspect("abc");
    expect(f.calls[0].url).toBe("https://x.supabase.co/functions/v1/secret-reveal?slug=abc");
    const g = fakeFetch(() => ({ body: { status: "active" } }));
    await new LinkPilot({ fetch: g.fn }).secrets.inspect("abc");
    expect(g.calls[0].url.startsWith(DEFAULT_REVEAL_URL)).toBe(true);
  });

  it("inspect reports the verification requirement and never sends the API key", async () => {
    const f = fakeFetch(() => ({
      body: {
        status: "active",
        needs_passphrase: false,
        enc_version: 1,
        views_remaining: 1,
        requires_verification: true,
        verification_hint: "a•••@c•••.com",
      },
    }));
    const s = await new LinkPilot({ apiKey: KEY, fetch: f.fn }).secrets.inspect("https://shrd.link/s/abcdefghij#k=SECRETKEY");
    expect(s).toMatchObject({ requiresVerification: true, verificationHint: "a•••@c•••.com", encVersion: 1, viewsRemaining: 1 });
    expect(f.calls[0].method).toBe("GET");
    expect(f.calls[0].headers.Authorization).toBeUndefined();
    expect(f.calls[0].url).not.toContain("SECRETKEY");
  });

  it("verifyStart and verifyCode send the documented actions", async () => {
    const f = fakeFetch((req) => {
      const b = req.body as Record<string, unknown>;
      return b.action === "verify_start"
        ? { body: { status: "code_sent", challenge_id: "c-1", expires_in: 600, max_attempts: 5 } }
        : { body: { status: "verified", verification_token: "tok.sig", expires_in: 900 } };
    });
    const c = new LinkPilot({ fetch: f.fn });
    const started = await c.secrets.verifyStart("https://shrd.link/s/abcdefghij#k=K", "ana@client.com", { locale: "en" });
    expect(started).toEqual({ challengeId: "c-1", expiresIn: 600, maxAttempts: 5 });
    const done = await c.secrets.verifyCode("abcdefghij", "c-1", "123 456");
    expect(done).toEqual({ verificationToken: "tok.sig", expiresIn: 900 });
    expect(f.calls[0].body).toEqual({ action: "verify_start", slug: "abcdefghij", email: "ana@client.com", locale: "en" });
    expect(f.calls[1].body).toEqual({ action: "verify_code", slug: "abcdefghij", challenge_id: "c-1", code: "123456" });
    for (const call of f.calls) expect(call.rawBody).not.toContain('"K"');
  });

  it("maps wrong_code with attempts_left, and verification_required", async () => {
    const f = fakeFetch(() => ({ status: 403, body: { error: "That code is not right", code: "wrong_code", attempts_left: 3 } }));
    const err = await new LinkPilot({ fetch: f.fn }).secrets.verifyCode("abc", "c-1", "000000").catch((e) => e);
    expect(err).toBeInstanceOf(SecretRevealError);
    expect(err.code).toBe("wrong_code");
    expect(err.attemptsLeft).toBe(3);

    const g = fakeFetch(() => ({
      status: 401,
      body: { error: "Verify your email address to open this secret", code: "verification_required" },
    }));
    const err2 = await new LinkPilot({ fetch: g.fn }).secrets.reveal("https://shrd.link/s/abc#k=AAAA").catch((e) => e);
    expect(err2).toBeInstanceOf(SecretRevealError);
    expect(err2.needsVerification).toBe(true);
    expect(err2.status).toBe(401);
  });

  it("reveal sends the token header, never the key, and decrypts locally", async () => {
    const plaintext = buildTemplatePayload("wifi", { ssid: "home", password: "PW-MARKER" });
    const sealed = await encryptPayload(plaintext);
    const shareUrl = withKeyFragment("https://shrd.link/s/abcdefghij", sealed.fragmentKey);
    const f = fakeFetch(() => ({
      body: {
        status: "revealed",
        payload: sealed.stored,
        enc_version: 1,
        is_final_view: true,
        views_remaining: 0,
        destroyed: true,
        attachments: [],
      },
    }));
    const out = await new LinkPilot({ apiKey: KEY, fetch: f.fn }).secrets.reveal(shareUrl, { verification: "tok.sig" });
    const req = f.calls[0];
    expect(req.method).toBe("POST");
    expect(req.headers["x-linkpilot-verification"]).toBe("tok.sig");
    expect(req.headers.Authorization).toBeUndefined();
    expect(req.body).toEqual({ slug: "abcdefghij" });
    expect(req.url).not.toContain(sealed.fragmentKey);
    expect(req.rawBody).not.toContain(sealed.fragmentKey);
    expect(out.text).toBe(plaintext);
    expect(out.template?.template).toBe("wifi");
    expect(out.isFinalView).toBe(true);
    expect(out.viewsRemaining).toBe(0);
  });

  it("reveal with a passphrase checks it server-side and uses it for the key", async () => {
    const sealed = await encryptPayload("two factor", "open sesame");
    const f = fakeFetch(() => ({ body: { status: "revealed", payload: sealed.stored, enc_version: 1 } }));
    const out = await new LinkPilot({ fetch: f.fn }).secrets.reveal(
      withKeyFragment("https://shrd.link/s/abcdefghij", sealed.fragmentKey),
      { passphrase: "open sesame" },
    );
    expect(f.calls[0].body).toEqual({ slug: "abcdefghij", passphrase: "open sesame" });
    expect(out.text).toBe("two factor");
    expect(out.template).toBeNull();
  });

  it("refuses to spend a view on a link without its key", async () => {
    const f = fakeFetch(() => ({ body: {} }));
    const err = await new LinkPilot({ fetch: f.fn }).secrets.reveal("https://shrd.link/s/abcdefghij").catch((e) => e);
    expect(err).toBeInstanceOf(SecretCryptoError);
    expect(err.code).toBe("missing_key");
    expect(f.calls).toHaveLength(0);
  });
});
