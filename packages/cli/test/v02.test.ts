/**
 * 0.2.0 commands: --max-views, templates, links upsert/update, and
 * secrets reveal with recipient verification. The SDK is faked; what is
 * asserted is what the CLI passes to it and what it prints.
 */

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { SecretRevealError, buildTemplatePayload, parseTemplatePayload } from "@uselinkpilot/sdk";

import { run } from "../src/run.js";
import { writeStored } from "../src/credentials.js";
import { parseArgs } from "../src/args.js";

const KEY = "lp_live_0123456789abcdef0123456789abcdef";
const LINK = "https://shrd.link/s/abcdefghij#k=KEYKEYKEY";

let dir: string;
let env: NodeJS.ProcessEnv;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "lp-cli-"));
  env = { LINKPILOT_CONFIG_DIR: dir };
  writeStored({ apiKey: KEY }, env);
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

function pipedStdin(text: string): NodeJS.ReadStream {
  const s = Readable.from([Buffer.from(text, "utf8")]) as unknown as NodeJS.ReadStream;
  (s as unknown as { isTTY: boolean }).isTTY = false;
  return s;
}

function ttyStdin(): NodeJS.ReadStream {
  const s = Readable.from([]) as unknown as NodeJS.ReadStream;
  (s as unknown as { isTTY: boolean }).isTTY = true;
  return s;
}

const linkRow = (extra: Record<string, unknown> = {}) => ({
  id: "l1",
  short_url: "https://shrd.link/launch",
  url: "https://example.com",
  slug: "launch",
  title: null,
  tags: [],
  status: "active",
  total_clicks: 0,
  expires_at: null,
  start_at: null,
  created_at: "",
  ...extra,
});

interface Opts {
  status?: Record<string, unknown>;
  revealText?: string;
  wrongCodes?: number;
  stdin?: NodeJS.ReadStream;
  answers?: string[];
  interactive?: boolean;
  files?: Record<string, string>;
}

function harness(o: Opts = {}) {
  const out: string[] = [];
  const err: string[] = [];
  const calls: Array<{ method: string; args: unknown[] }> = [];
  const questions: Array<{ q: string; hidden: boolean }> = [];
  const answers = [...(o.answers ?? [])];
  let wrong = o.wrongCodes ?? 0;
  const fake = {
    secrets: {
      create: async (a: Record<string, unknown>) => {
        calls.push({ method: "secrets.create", args: [a] });
        const mv = a.maxViews === "unlimited" || a.burnAfterRead === false ? null : ((a.maxViews as number) ?? 1);
        return {
          id: "sec_1",
          secretUrl: "https://shrd.link/s/abcdefghij",
          shareUrl: LINK,
          fragmentKey: "KEYKEYKEY",
          expiresAt: null,
          burnAfterRead: mv === 1,
          maxViews: mv,
          viewsUsed: 0,
          template: (a.template as string) ?? null,
        };
      },
      inspect: async (...args: unknown[]) => {
        calls.push({ method: "secrets.inspect", args });
        return {
          status: "active",
          needsPassphrase: false,
          encVersion: 1,
          viewsRemaining: 1,
          requiresVerification: false,
          verificationHint: null,
          ...(o.status ?? {}),
        };
      },
      verifyStart: async (...args: unknown[]) => {
        calls.push({ method: "secrets.verifyStart", args });
        return { challengeId: "c-1", expiresIn: 600, maxAttempts: 5 };
      },
      verifyCode: async (...args: unknown[]) => {
        calls.push({ method: "secrets.verifyCode", args });
        if (wrong > 0) {
          wrong--;
          throw new SecretRevealError({ code: "wrong_code", status: 403, message: "That code is not right", attemptsLeft: 4 });
        }
        return { verificationToken: "tok.sig", expiresIn: 900 };
      },
      reveal: async (...args: unknown[]) => {
        calls.push({ method: "secrets.reveal", args });
        const text = o.revealText ?? "hunter2";
        return { text, template: parseTemplatePayload(text), isFinalView: true, viewsRemaining: 0, attachments: [] };
      },
    },
    links: {
      upsert: async (...args: unknown[]) => {
        calls.push({ method: "links.upsert", args });
        return { link: linkRow(), created: true, replayed: false };
      },
      update: async (...args: unknown[]) => {
        calls.push({ method: "links.update", args });
        return linkRow({ start_at: "2027-01-04T09:00:00.000Z" });
      },
    },
  };
  return {
    out,
    err,
    calls,
    questions,
    deps: {
      env,
      out: (s: string) => out.push(s),
      err: (s: string) => err.push(s),
      makeClient: () => fake as never,
      stdin: o.stdin ?? ttyStdin(),
      interactive: o.interactive,
      prompt: async (q: string, opts: { hidden: boolean }) => {
        questions.push({ q, hidden: opts.hidden });
        return answers.shift() ?? "";
      },
      readFile: (p: string) => {
        const v = o.files?.[p];
        if (v === undefined) throw new Error(`ENOENT: ${p}`);
        return v;
      },
    },
  };
}

describe("argument parsing", () => {
  it("keeps every value of a repeated flag", () => {
    const p = parseArgs(["secret", "--field", "a=1", "--field=b=2", "--field", "c=3"]);
    expect(p.multi.field).toEqual(["a=1", "b=2", "c=3"]);
    expect(p.flags.field).toBe("c=3");
  });
});

describe("secrets create --max-views", () => {
  it("passes a number and unlimited through, and prints what will happen", async () => {
    const h = harness({ stdin: pipedStdin("x\n") });
    expect(await run(["secrets", "create", "--max-views", "3"], h.deps)).toBe(0);
    expect(h.calls[0].args[0]).toMatchObject({ secret: "x", maxViews: 3 });
    expect(h.out.join("\n")).toMatch(/after 3 views/);

    const h2 = harness({ stdin: pipedStdin("x\n") });
    await run(["secret", "--max-views", "unlimited", "--json"], h2.deps);
    expect(h2.calls[0].args[0]).toMatchObject({ maxViews: "unlimited" });
    expect(JSON.parse(h2.out.join("\n"))).toMatchObject({ max_views: null, views_used: 0 });
  });

  it("refuses a malformed value", async () => {
    const h = harness({ stdin: pipedStdin("x\n") });
    expect(await run(["secret", "--max-views", "lots"], h.deps)).toBe(1);
    expect(h.err.join("\n")).toMatch(/1 to 10, or "unlimited"/);
    expect(h.calls).toHaveLength(0);
  });
});

describe("secrets create --template", () => {
  it("takes --field values outside a terminal, and reads key=- from stdin", async () => {
    const h = harness({ stdin: pipedStdin("PW-MARKER\n"), interactive: false });
    const code = await run(
      ["secrets", "create", "--template", "wifi", "--field", "ssid=home", "--field", "password=-"],
      h.deps,
    );
    expect(code).toBe(0);
    expect(h.calls[0].args[0]).toMatchObject({ template: "wifi", fields: { ssid: "home", password: "PW-MARKER" } });
    expect(h.questions).toHaveLength(0);
    // Nothing sensitive went through argv, so no warning.
    expect(h.err.join("\n")).not.toMatch(/shell history/);
    expect(h.out.join("\n")).not.toContain("PW-MARKER");
  });

  it("warns when a password field came from argv", async () => {
    const h = harness({ interactive: false });
    await run(["secret", "--template", "wifi", "--field", "ssid=home", "--field", "password=hunter2"], h.deps);
    expect(h.err.join("\n")).toMatch(/password was passed as a command-line argument/);
  });

  it("asks for each missing field in a terminal, hiding passwords, re-asking required ones", async () => {
    const h = harness({ answers: ["https://app.example.com", "", "ana", "s3cret", ""] });
    expect(await run(["secret", "--template", "website_login"], h.deps)).toBe(0);
    expect(h.questions.map((q) => [q.q, q.hidden])).toEqual([
      ["Login URL: ", false],
      ["Username or email: ", false],
      ["Username or email: ", false],
      ["Password (input hidden): ", true],
      ["Notes (optional, Enter to skip): ", false],
    ]);
    expect(h.err.join("\n")).toMatch(/Username or email is required/);
    expect(h.calls[0].args[0]).toMatchObject({
      template: "website_login",
      fields: { url: "https://app.example.com", username: "ana", password: "s3cret" },
    });
  });

  it("reads an SSH key from a file", async () => {
    const pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n";
    const h = harness({ interactive: false, files: { "/k/id": pem } });
    await run(
      ["secret", "--template", "ssh_key", "--field", "host=h", "--field", "user=u", "--field-file", "privateKey=/k/id"],
      h.deps,
    );
    expect((h.calls[0].args[0] as { fields: Record<string, string> }).fields.privateKey).toBe(pem.replace(/\n$/, ""));
  });

  it("refuses an unknown template and --field without --template", async () => {
    const h = harness({ interactive: false });
    expect(await run(["secret", "--template", "nope"], h.deps)).toBe(1);
    expect(h.err.join("\n")).toMatch(/Unknown template "nope"/);
    const h2 = harness({ interactive: false });
    expect(await run(["secret", "--field", "a=b"], h2.deps)).toBe(1);
    expect(h2.err.join("\n")).toMatch(/--field needs --template/);
  });

  it("lists the templates", async () => {
    const h = harness();
    expect(await run(["secrets", "templates"], h.deps)).toBe(0);
    const printed = h.out.join("\n");
    expect(printed).toContain("website_login");
    expect(printed).toContain("ssid*, password*, security");
  });
});

describe("links upsert / update", () => {
  it("upserts with an idempotency key, then schedules start_at with a PATCH", async () => {
    const h = harness();
    const code = await run(
      [
        "links",
        "upsert",
        "launch",
        "--url",
        "https://example.com",
        "--tags",
        "q4,launch",
        "--idempotency-key",
        "k-1",
        "--start-at",
        "2027-01-04T09:00:00Z",
      ],
      h.deps,
    );
    expect(code).toBe(0);
    expect(h.calls[0]).toEqual({
      method: "links.upsert",
      args: ["launch", { url: "https://example.com", domain: undefined, title: undefined, tags: ["q4", "launch"] }, { idempotencyKey: "k-1" }],
    });
    expect(h.calls[1]).toEqual({
      method: "links.update",
      args: ["l1", { startAt: "2027-01-04T09:00:00.000Z" }, { idempotencyKey: "k-1:start_at" }],
    });
    expect(h.out.join("\n")).toMatch(/created/);
  });

  it("needs a slug and --url", async () => {
    const h = harness();
    expect(await run(["links", "upsert", "launch"], h.deps)).toBe(1);
    expect(h.err.join("\n")).toMatch(/Usage: linkpilot links upsert/);
  });

  it("update sends only the given fields; never/now/empty clear", async () => {
    const h = harness();
    await run(
      ["links", "update", "l1", "--title=", "--tags=", "--status", "paused", "--expires-at", "never", "--start-at", "now"],
      h.deps,
    );
    expect(h.calls[0].args).toEqual([
      "l1",
      { title: null, tags: [], status: "paused", expiresAt: null, startAt: null },
      { idempotencyKey: undefined },
    ]);
  });

  it("update refuses nothing to change and a bad date", async () => {
    const h = harness();
    expect(await run(["links", "update", "l1"], h.deps)).toBe(1);
    expect(h.err.join("\n")).toMatch(/Nothing to change/);
    const h2 = harness();
    expect(await run(["links", "update", "l1", "--start-at", "tomorrow"], h2.deps)).toBe(1);
    expect(h2.err.join("\n")).toMatch(/ISO 8601/);
    expect(h2.calls).toHaveLength(0);
  });
});

describe("secrets reveal", () => {
  it("prints the plaintext and notes the last view", async () => {
    const h = harness();
    expect(await run(["secrets", "reveal", LINK], h.deps)).toBe(0);
    expect(h.out).toEqual(["hunter2"]);
    expect(h.err.join("\n")).toMatch(/last view/);
    expect(h.calls.map((c) => c.method)).toEqual(["secrets.inspect", "secrets.reveal"]);
  });

  it("prints a templated secret as labelled lines", async () => {
    const h = harness({ revealText: buildTemplatePayload("wifi", { ssid: "home", password: "p" }) });
    await run(["secrets", "reveal", LINK], h.deps);
    expect(h.out.join("\n")).toBe("Network name (SSID): home\nPassword: p");
  });

  it("asks for the email and the code in a terminal, retrying a wrong code", async () => {
    const h = harness({
      status: { requiresVerification: true, verificationHint: "a•••@c•••.com", viewsRemaining: 2 },
      answers: ["ana@client.com", "000000", "123456"],
      wrongCodes: 1,
    });
    expect(await run(["secrets", "reveal", LINK], h.deps)).toBe(0);
    expect(h.questions[0].q).toContain("a•••@c•••.com");
    expect(h.calls.find((c) => c.method === "secrets.verifyStart")?.args.slice(1)).toEqual(["ana@client.com"]);
    expect(h.err.join("\n")).toMatch(/not right. 4 tries left/);
    const reveal = h.calls.find((c) => c.method === "secrets.reveal");
    expect(reveal?.args[1]).toMatchObject({ verification: "tok.sig" });
  });

  it("outside a terminal: --email sends the code and exits 2, then --challenge/--code opens it", async () => {
    const status = { requiresVerification: true, verificationHint: "@client.com" };
    const h = harness({ status, interactive: false });
    expect(await run(["secrets", "reveal", LINK, "--email", "ana@client.com"], h.deps)).toBe(2);
    expect(h.err.join("\n")).toMatch(/--challenge c-1 --code/);
    expect(h.calls.some((c) => c.method === "secrets.reveal")).toBe(false);

    const h2 = harness({ status, interactive: false });
    expect(await run(["secrets", "reveal", LINK, "--challenge", "c-1", "--code", "123456"], h2.deps)).toBe(0);
    expect(h2.calls.find((c) => c.method === "secrets.verifyCode")?.args).toEqual([LINK, "c-1", "123456"]);
    expect(h2.out).toEqual(["hunter2"]);
  });

  it("explains what to pass when it cannot ask", async () => {
    const h = harness({ status: { requiresVerification: true, verificationHint: null }, interactive: false });
    expect(await run(["secrets", "reveal", LINK], h.deps)).toBe(1);
    expect(h.err.join("\n")).toMatch(/--email/);
    const h2 = harness({ status: { needsPassphrase: true }, interactive: false });
    expect(await run(["secrets", "reveal", LINK], h2.deps)).toBe(1);
    expect(h2.err.join("\n")).toMatch(/--passphrase/);
  });

  it("asks for the passphrase hidden, and refuses a secret that is gone", async () => {
    const h = harness({ status: { needsPassphrase: true }, answers: ["open sesame"] });
    await run(["secrets", "reveal", LINK], h.deps);
    expect(h.questions[0]).toEqual({ q: "Passphrase (input hidden): ", hidden: true });
    expect(h.calls.find((c) => c.method === "secrets.reveal")?.args[1]).toMatchObject({ passphrase: "open sesame" });

    const h2 = harness({ status: { status: "burned" } });
    expect(await run(["secrets", "reveal", LINK], h2.deps)).toBe(1);
    expect(h2.err.join("\n")).toMatch(/burned/);
  });

  it("does not need an API key", async () => {
    rmSync(dir, { recursive: true, force: true });
    dir = mkdtempSync(join(tmpdir(), "lp-cli-"));
    const h = harness();
    h.deps.env = { LINKPILOT_CONFIG_DIR: dir };
    expect(await run(["secrets", "reveal", LINK], h.deps)).toBe(0);
  });

  it("maps reveal error codes to plain messages", async () => {
    const h = harness();
    h.deps.makeClient = () =>
      ({
        secrets: {
          inspect: async () => {
            throw new SecretRevealError({ code: "not_found", status: 404, message: "Secret link not found" });
          },
        },
      }) as never;
    expect(await run(["secrets", "reveal", LINK], h.deps)).toBe(1);
    expect(h.err.join("\n")).toBe("No secret at that link.");
  });
});

describe("login", () => {
  it("names the plan instead of printing [object Object]", async () => {
    const h = harness();
    h.deps.makeClient = () => ({ me: async () => ({ plan: { slug: "pro", name: "Pro" } }) }) as never;
    expect(await run(["login", "--key", KEY], h.deps)).toBe(0);
    expect(h.out.join("\n")).toMatch(/on the Pro plan/);
    expect(h.out.join("\n")).not.toContain("[object Object]");
  });
});

describe("subcommands", () => {
  it("rejects unknown ones", async () => {
    const h = harness();
    expect(await run(["secrets", "frob"], h.deps)).toBe(1);
    expect(h.err.join("\n")).toMatch(/Use: create, list, reveal, revoke, templates/);
  });
});
