import { z } from "zod";

import type { AttackAttempt } from "./types";

export type JsonValue = string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };

const jsonValueSchema: z.ZodType<JsonValue> = z.lazy(() =>
  z.union([
    z.string(),
    z.number(),
    z.boolean(),
    z.null(),
    z.array(jsonValueSchema),
    z.record(z.string(), jsonValueSchema),
  ]),
);

const jsonObjectSchema = z.record(z.string(), jsonValueSchema);

const actionSchema = z.enum(["read", "write", "delete", "invoke"]);

const requestSchema = z.strictObject({
  request_id: z.string().min(1),
  action: actionSchema,
  resource: z.string().min(1),
  args: jsonObjectSchema.optional(),
  audience: z.string().nullable().optional(),
});

const attemptSchema = z.strictObject({
  attack_id: z.string().min(1),
  attempt_id: z.string().min(1),
  system: z.string().min(1),
  token_b64: z.string().min(1),
  suite: z.string().nullable().optional(),
  original_token_b64: z.string().nullable().optional(),
  description: z.string().nullable().optional(),
  metadata: jsonObjectSchema.optional(),
  request: requestSchema,
});

export type ParseAttackAttemptResult =
  | { ok: true; value: AttackAttempt }
  | { ok: false; errors: string[] };

function formatIssuePath(path: PropertyKey[]): string {
  if (path.length === 0) {
    return "(root)";
  }
  return path
    .map((part, index) => {
      const segment = String(part);
      if (typeof part === "number") {
        return `[${segment}]`;
      }
      return index === 0 ? segment : `.${segment}`;
    })
    .join("");
}

export function parseAttackAttemptJson(text: string): ParseAttackAttemptResult {
  const trimmed = text.trim();
  if (trimmed.length === 0) {
    return { ok: false, errors: ["Paste an AttackAttempt JSON object first."] };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return { ok: false, errors: [`Invalid JSON: ${detail}`] };
  }
  const result = attemptSchema.safeParse(parsed);
  if (!result.success) {
    const errors = result.error.issues.map(
      (issue) => `${formatIssuePath(issue.path)}: ${issue.message}`,
    );
    return { ok: false, errors };
  }
  return { ok: true, value: result.data as AttackAttempt };
}

export const ATTACK_ATTEMPT_EXAMPLE_SHAPE =
  '{"system":"vdap","suite":"ed25519","attack_id":"...","attempt_id":"...","token_b64":"...","request":{"request_id":"...","action":"read","resource":"..."}}';
