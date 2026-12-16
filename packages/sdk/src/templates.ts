/**
 * Typed credential templates for secret links.
 *
 * A templated secret is still one plaintext string, encrypted exactly like
 * free text. Only its shape differs:
 *
 *   {"v":2,"template":"website_login","fields":{"url":"https://…","username":"…","password":"…"}}
 *
 * The server never sees the fields. It stores the ciphertext and, in clear,
 * only the template id, so the dashboard can say "Website login" without the
 * key. The reveal page shows each field with its own copy button.
 *
 * The list below mirrors `src/lib/secretTemplates.ts` in the LinkPilot web
 * app (ids, field keys, order, types and which fields are required). The
 * English labels mirror `src/locales/en/secretTemplates.json`. If the web app
 * adds a template, add it here in the same order.
 */

export type TemplateFieldType = "text" | "password" | "url" | "textarea" | "email" | "number";

export interface TemplateField {
  /** Key inside `fields`. */
  key: string;
  type: TemplateFieldType;
  required: boolean;
  /** English label, as the reveal page shows it. */
  label: string;
}

export const SECRET_TEMPLATE_IDS = [
  "website_login",
  "hosting",
  "domain_registrar",
  "google_ads",
  "meta_business",
  "database",
  "wifi",
  "ssh_key",
] as const;

export type SecretTemplateId = (typeof SECRET_TEMPLATE_IDS)[number];

export interface SecretTemplate {
  id: SecretTemplateId;
  /** English name, as the dashboard shows it. */
  label: string;
  fields: readonly TemplateField[];
}

const LABELS: Record<string, string> = {
  url: "Login URL",
  username: "Username or email",
  password: "Password",
  notes: "Notes",
  provider: "Provider",
  registrar: "Registrar",
  twoFactorNote: "Two-factor note",
  accountId: "Account ID",
  businessId: "Business ID",
  inviteEmail: "Email to invite",
  host: "Host",
  port: "Port",
  database: "Database name",
  user: "User",
  ssid: "Network name (SSID)",
  security: "Security type",
  privateKey: "Private key",
  passphrase: "Key passphrase",
};

const f = (key: string, type: TemplateFieldType, required = false): TemplateField => ({
  key,
  type,
  required,
  label: LABELS[key] ?? key,
});

/** Every template, with its fields in display order. */
export const SECRET_TEMPLATES: readonly SecretTemplate[] = [
  {
    id: "website_login",
    label: "Website login",
    fields: [f("url", "url", true), f("username", "text", true), f("password", "password", true), f("notes", "textarea")],
  },
  {
    id: "hosting",
    label: "Hosting account",
    fields: [
      f("provider", "text", true),
      f("url", "url"),
      f("username", "text", true),
      f("password", "password", true),
      f("twoFactorNote", "textarea"),
    ],
  },
  {
    id: "domain_registrar",
    label: "Domain registrar",
    fields: [
      f("registrar", "text", true),
      f("url", "url"),
      f("username", "text", true),
      f("password", "password", true),
      f("twoFactorNote", "textarea"),
    ],
  },
  {
    id: "google_ads",
    label: "Google Ads access",
    fields: [f("accountId", "text", true), f("inviteEmail", "email", true), f("notes", "textarea")],
  },
  {
    id: "meta_business",
    label: "Meta Business access",
    fields: [f("businessId", "text", true), f("inviteEmail", "email", true), f("notes", "textarea")],
  },
  {
    id: "database",
    label: "Database",
    fields: [
      f("host", "text", true),
      f("port", "number"),
      f("database", "text", true),
      f("user", "text", true),
      f("password", "password", true),
    ],
  },
  {
    id: "wifi",
    label: "Wi-Fi network",
    fields: [f("ssid", "text", true), f("password", "password", true), f("security", "text")],
  },
  {
    id: "ssh_key",
    label: "SSH key",
    fields: [f("host", "text", true), f("user", "text", true), f("privateKey", "textarea", true), f("passphrase", "password")],
  },
];

export const TEMPLATE_PAYLOAD_VERSION = 2;
/** Per field, before encryption. Same limit as the web app. */
export const TEMPLATE_FIELD_MAX = 10_000;

export type FieldValues = Record<string, string>;

export interface FieldProblem {
  key: string;
  problem: "required" | "url" | "email" | "number" | "too_long" | "unknown_field";
}

export function isSecretTemplateId(value: unknown): value is SecretTemplateId {
  return typeof value === "string" && (SECRET_TEMPLATE_IDS as readonly string[]).includes(value);
}

export function getSecretTemplate(id: unknown): SecretTemplate | null {
  return SECRET_TEMPLATES.find((t) => t.id === id) ?? null;
}

const URL_RE = /^https?:\/\/[^\s]+$/i;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const NUMBER_RE = /^\d{1,10}$/;

/**
 * What is wrong with these values for this template; empty when they can be
 * sent. Same rules as the dashboard form, plus a check for keys the template
 * does not have (a typo would otherwise vanish silently).
 */
export function validateTemplateFields(templateId: SecretTemplateId, values: FieldValues): FieldProblem[] {
  const template = getSecretTemplate(templateId);
  if (!template) throw new Error(`Unknown secret template "${String(templateId)}". Use one of: ${SECRET_TEMPLATE_IDS.join(", ")}.`);
  const problems: FieldProblem[] = [];
  for (const key of Object.keys(values)) {
    if (!template.fields.some((x) => x.key === key)) problems.push({ key, problem: "unknown_field" });
  }
  for (const field of template.fields) {
    const v = (values[field.key] ?? "").trim();
    if (!v) {
      if (field.required) problems.push({ key: field.key, problem: "required" });
      continue;
    }
    if (v.length > TEMPLATE_FIELD_MAX) problems.push({ key: field.key, problem: "too_long" });
    else if (field.type === "url" && !URL_RE.test(v)) problems.push({ key: field.key, problem: "url" });
    else if (field.type === "email" && !EMAIL_RE.test(v)) problems.push({ key: field.key, problem: "email" });
    else if (field.type === "number" && !NUMBER_RE.test(v)) problems.push({ key: field.key, problem: "number" });
  }
  return problems;
}

const PROBLEM_TEXT: Record<FieldProblem["problem"], string> = {
  required: "is required",
  url: "must be a full address starting with http:// or https://",
  email: "must be an email address",
  number: "must be a number",
  too_long: `is longer than ${TEMPLATE_FIELD_MAX} characters`,
  unknown_field: "is not a field of this template",
};

/**
 * The v2 plaintext to encrypt for a templated secret.
 *
 * Throws on a missing required field, a malformed value or a key the
 * template does not have. Fields keep the template's order and empty ones are
 * left out. Values are trimmed at the ends, except passwords and private
 * keys, which are kept exactly as given.
 *
 * `secrets.create({ template, fields })` calls this for you; use it directly
 * only if you encrypt yourself.
 */
export function buildTemplatePayload(templateId: SecretTemplateId, fields: FieldValues): string {
  const template = getSecretTemplate(templateId);
  if (!template) throw new Error(`Unknown secret template "${String(templateId)}". Use one of: ${SECRET_TEMPLATE_IDS.join(", ")}.`);
  for (const [key, v] of Object.entries(fields)) {
    if (typeof v !== "string") throw new Error(`Template field "${key}" must be a string.`);
  }
  const problems = validateTemplateFields(templateId, fields);
  if (problems.length > 0) {
    const list = problems.map((p) => `"${p.key}" ${PROBLEM_TEXT[p.problem]}`).join("; ");
    throw new Error(`Template ${templateId}: ${list}.`);
  }
  const out: FieldValues = {};
  for (const field of template.fields) {
    const raw = fields[field.key] ?? "";
    const exact = field.type === "password" || field.key === "privateKey";
    const v = exact ? raw : raw.trim();
    if (v.trim() !== "") out[field.key] = v;
  }
  return JSON.stringify({ v: TEMPLATE_PAYLOAD_VERSION, template: templateId, fields: out });
}

export interface ParsedTemplateField {
  key: string;
  label: string;
  value: string;
  type: TemplateFieldType;
  /** False for a key this version does not know (written by a newer client). */
  known: boolean;
}

export interface ParsedTemplate {
  template: SecretTemplateId;
  label: string;
  fields: ParsedTemplateField[];
}

/**
 * Read a decrypted plaintext. Returns null for anything that is not exactly a
 * v2 payload of a known template with string fields: that is free text, the
 * same fallback the reveal page uses.
 */
export function parseTemplatePayload(plaintext: string | null | undefined): ParsedTemplate | null {
  const trimmed = (plaintext ?? "").trim();
  if (!trimmed.startsWith("{") || !trimmed.includes('"v"')) return null;
  let data: unknown;
  try {
    data = JSON.parse(trimmed);
  } catch {
    return null;
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) return null;
  const obj = data as { v?: unknown; template?: unknown; fields?: unknown };
  if (obj.v !== TEMPLATE_PAYLOAD_VERSION || !isSecretTemplateId(obj.template)) return null;
  if (!obj.fields || typeof obj.fields !== "object" || Array.isArray(obj.fields)) return null;
  const values = obj.fields as Record<string, unknown>;
  if (Object.values(values).some((v) => typeof v !== "string")) return null;

  const template = getSecretTemplate(obj.template) as SecretTemplate;
  const fields: ParsedTemplateField[] = [];
  for (const field of template.fields) {
    const v = values[field.key];
    if (typeof v === "string" && v !== "") {
      fields.push({ key: field.key, label: field.label, value: v, type: field.type, known: true });
    }
  }
  for (const [key, v] of Object.entries(values)) {
    if (!template.fields.some((x) => x.key === key) && typeof v === "string" && v !== "") {
      fields.push({ key, label: key, value: v, type: "text", known: false });
    }
  }
  return { template: template.id, label: template.label, fields };
}
