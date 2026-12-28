import nodemailer from 'nodemailer';

/**
 * SMTP delivery for email notification channels. The server is configured once per installation, in the environment
 * (never per channel, so an admin of the UI cannot point Segmentra at an arbitrary mail server):
 *   SEGMENTRA_SMTP_URL   smtp://user:pass@mail.example.com:587 (STARTTLS required) or smtps://...:465 (implicit TLS)
 *   SEGMENTRA_SMTP_FROM  sender address, e.g. "Segmentra <segmentra@example.com>"
 *   SEGMENTRA_SMTP_ALLOW_PLAINTEXT=true  only for a relay on a trusted network that offers no TLS
 * A channel only names its recipients: {"to": "secops@example.com"} or {"to": ["a@example.com", "b@example.com"]}.
 */

export const EMAIL_RECIPIENTS_MAX = 20;
const ADDRESS_RE = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;

export interface SmtpSettings {
  url: string;
  from: string;
  secure: boolean;
  requireTls: boolean;
}

/** SMTP settings from the environment; throws a message fit for the notification log when they are missing or invalid. */
export function smtpSettings(envVars: Record<string, string | undefined> = process.env): SmtpSettings {
  const url = (envVars.SEGMENTRA_SMTP_URL ?? '').trim();
  const from = (envVars.SEGMENTRA_SMTP_FROM ?? '').trim();
  if (!url || !from) throw new Error('Email is not configured: set SEGMENTRA_SMTP_URL and SEGMENTRA_SMTP_FROM on the API');
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error('SEGMENTRA_SMTP_URL is not a valid URL (expected smtp://user:pass@host:587 or smtps://host:465)');
  }
  if (parsed.protocol !== 'smtp:' && parsed.protocol !== 'smtps:') throw new Error('SEGMENTRA_SMTP_URL must start with smtp:// or smtps://');
  if (/[\r\n]/.test(from)) throw new Error('SEGMENTRA_SMTP_FROM must be a single line');
  const secure = parsed.protocol === 'smtps:';
  return { url, from, secure, requireTls: !secure && envVars.SEGMENTRA_SMTP_ALLOW_PLAINTEXT !== 'true' };
}

/** Recipients of a channel config ({to} or legacy {email}; a string, a comma-separated string or an array), validated. */
export function emailRecipients(config: any): string[] {
  const raw = config?.to ?? config?.email;
  const list = (Array.isArray(raw) ? raw : String(raw ?? '').split(',')).map((a) => String(a).trim()).filter(Boolean);
  if (list.length === 0) throw new Error('Email recipient not configured: set {"to": "address@example.com"}');
  if (list.length > EMAIL_RECIPIENTS_MAX) throw new Error(`Too many email recipients (at most ${EMAIL_RECIPIENTS_MAX})`);
  for (const a of list) {
    if (a.length > 254 || !ADDRESS_RE.test(a)) throw new Error(`Invalid email recipient: ${a.slice(0, 80)}`);
  }
  return [...new Set(list)];
}

const oneLine = (v: unknown) => String(v ?? '').replace(/[\r\n\t]+/g, ' ').trim();

function renderValue(v: unknown, indent: string): string {
  if (v == null) return '';
  if (Array.isArray(v)) {
    if (v.every((x) => x == null || typeof x !== 'object')) return v.map(oneLine).join(', ');
    return v.map((x) => `\n${indent}- ${typeof x === 'object' ? JSON.stringify(x) : oneLine(x)}`).join('');
  }
  if (typeof v === 'object') return JSON.stringify(v);
  return oneLine(v);
}

/** Plain-text email for a notification (exported for tests). No HTML part: nothing from an event is ever markup. */
export function buildEmail(payload: { eventType: string; subject: string; body: Record<string, any> }): { subject: string; text: string } {
  const lines = [oneLine(payload.subject), '', `Event: ${payload.eventType}`];
  for (const [k, v] of Object.entries(payload.body ?? {})) {
    const rendered = renderValue(v, '  ');
    if (rendered !== '') lines.push(`${k}: ${rendered}`);
  }
  lines.push('', `Sent by Segmentra at ${new Date().toISOString()}`);
  return { subject: `[Segmentra] ${oneLine(payload.subject)}`.slice(0, 200), text: lines.join('\n') };
}

export const EMAIL_TIMEOUT_MS = 20_000;

/**
 * nodemailer reads options from the URL's query string and lets them win over the ones passed next to it. TLS and
 * local access are decided here (the scheme and SEGMENTRA_SMTP_ALLOW_PLAINTEXT), so ?requireTLS=false or
 * ?ignoreTLS=true is dropped; other options (?name=, ?tls.servername=) are kept.
 */
const FIXED_OPTIONS = new Set(['secure', 'requiretls', 'ignoretls', 'opportunistictls', 'disablefileaccess', 'disableurlaccess']);
export function withoutTlsOverrides(rawUrl: string): string {
  const url = new URL(rawUrl);
  for (const key of [...url.searchParams.keys()]) if (FIXED_OPTIONS.has(key.toLowerCase())) url.searchParams.delete(key);
  return url.toString();
}

export async function sendEmailNotification(config: any, payload: { eventType: string; subject: string; body: Record<string, any> }): Promise<void> {
  const to = emailRecipients(config);
  const smtp = smtpSettings();
  // The URL goes INSIDE the options: next to a URL string, nodemailer takes a second argument as message defaults and
  // ignores requireTLS and the timeouts, so the password would go out in clear text to a server without STARTTLS.
  const transport = nodemailer.createTransport({
    url: withoutTlsOverrides(smtp.url),
    secure: smtp.secure,
    requireTLS: smtp.requireTls,
    connectionTimeout: EMAIL_TIMEOUT_MS,
    greetingTimeout: EMAIL_TIMEOUT_MS,
    socketTimeout: EMAIL_TIMEOUT_MS,
    disableFileAccess: true,
    disableUrlAccess: true,
  } as any);
  try {
    const { subject, text } = buildEmail(payload);
    await transport.sendMail({ from: smtp.from, to, subject, text });
  } finally {
    transport.close();
  }
}
