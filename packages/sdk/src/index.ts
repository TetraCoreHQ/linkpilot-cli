/**
 * @uselinkpilot/sdk — typed client for the LinkPilot API v1.
 *
 * Secrets are encrypted in YOUR process. LinkPilot receives ciphertext and no
 * key, and cannot decrypt what it stores. See `secrets.create`.
 */
export {
  LinkPilot,
  LinkPilotApiError,
  SecretRevealError,
  DEFAULT_BASE_URL,
  DEFAULT_REVEAL_URL,
  API_KEY_PREFIX,
  MAX_VIEWS_LIMIT,
  VERIFICATION_HEADER,
  parseShareUrl,
  resolveMaxViews,
} from "./client.js";
export type {
  ClientOptions,
  Me,
  Link,
  CreateLinkInput,
  UpsertLinkInput,
  UpsertLinkResult,
  UpdateLinkInput,
  WriteOptions,
  SecretSummary,
  AllowedRecipient,
  MaskedAllowedRecipient,
  CreatedSecret,
  CreateSecretInput,
  SecretStatus,
  VerificationStarted,
  VerificationResult,
  RevealOptions,
  RevealedSecret,
  RevealedAttachment,
  Paged,
} from "./client.js";
export { API_ERROR_CODES, ERROR_STATUS } from "./errors.js";
export type { ApiErrorCode } from "./errors.js";
export {
  SECRET_TEMPLATES,
  SECRET_TEMPLATE_IDS,
  TEMPLATE_PAYLOAD_VERSION,
  TEMPLATE_FIELD_MAX,
  buildTemplatePayload,
  parseTemplatePayload,
  validateTemplateFields,
  getSecretTemplate,
  isSecretTemplateId,
} from "./templates.js";
export type {
  SecretTemplate,
  SecretTemplateId,
  TemplateField,
  TemplateFieldType,
  FieldValues,
  FieldProblem,
  ParsedTemplate,
  ParsedTemplateField,
} from "./templates.js";
export * as crypto from "./crypto.js";
