import { ZodError } from 'zod';

/** Map known error types (pg, zod, body-parser) to a client-facing status + payload. */
export function mapError(err: any): { status: number; body: Record<string, unknown> } | null {
  if (err instanceof ZodError) {
    return { status: 400, body: { error: 'invalid_body', details: err.issues } };
  }
  // body-parser errors (malformed JSON, payload too large)
  if (err && typeof err.status === 'number' && err.status >= 400 && err.status < 500 && err.type) {
    return { status: err.status, body: { error: err.type === 'entity.parse.failed' ? 'invalid_json' : String(err.type) } };
  }
  // Express could not percent-decode a path parameter ("/hosts/%zz").
  if (err instanceof URIError) {
    return { status: 400, body: { error: 'invalid_url', message: 'The URL contains an invalid percent-encoding.' } };
  }
  const code = typeof err?.code === 'string' ? err.code : null;
  switch (code) {
    case 'secret_decrypt_failed': // services/crypto.ts SecretDecryptError: the message is safe and tells the admin what to fix
      return { status: 500, body: { error: 'secret_decrypt_failed', message: String(err.message ?? 'A stored secret could not be decrypted.') } };
    case '22021': // character_not_in_repertoire: a NUL character in a text value
    case '22P05': // untranslatable_character: the same inside JSON
    case '22P02': // invalid_text_representation (e.g. malformed uuid)
    case '22007': // invalid_datetime_format
    case '22008': // datetime_field_overflow
      return { status: 400, body: { error: 'invalid_input', message: 'One or more values have an invalid format.' } };
    case '23505':
      return { status: 409, body: { error: 'conflict', message: 'A record with these values already exists.', constraint: err.constraint } };
    case '23503':
      return {
        status: 409,
        body: {
          error: 'referenced_by_other_records',
          message: 'This record is in use by other records (or references a record that does not exist) and cannot be changed or deleted.',
          constraint: err.constraint
        }
      };
    case '23502':
      return { status: 400, body: { error: 'missing_required_field', message: `A required field is missing${err.column ? `: ${err.column}` : ''}.` } };
    case '23514':
      return { status: 400, body: { error: 'constraint_violation', message: 'A value violates a data constraint.', constraint: err.constraint } };
    default:
      return null;
  }
}
