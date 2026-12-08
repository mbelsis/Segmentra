// Email notification channels (services/email.ts): SMTP settings come from the environment only, TLS is required
// unless explicitly waived, recipients are validated (no header injection), the message is plain text.
// Run after `npm run build -w apps/api`: node --test --test-reporter=tap tests/email-notifications.test.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';

process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'email-test-secret-0123456789abcdef0123';
process.env.SEGMENTRA_KEK_B64 ||= Buffer.alloc(32, 7).toString('base64');

const email = await import(new URL('../apps/api/dist/services/email.js', import.meta.url).href);

test('SMTP settings: both variables needed, smtp/smtps only, STARTTLS required unless waived', () => {
  assert.throws(() => email.smtpSettings({}), /not configured/);
  assert.throws(() => email.smtpSettings({ SEGMENTRA_SMTP_URL: 'smtp://mail.example.com:587' }), /not configured/);
  assert.throws(() => email.smtpSettings({ SEGMENTRA_SMTP_URL: 'http://mail.example.com', SEGMENTRA_SMTP_FROM: 'a@example.com' }), /smtp:\/\/ or smtps:\/\//);
  assert.throws(() => email.smtpSettings({ SEGMENTRA_SMTP_URL: 'not a url', SEGMENTRA_SMTP_FROM: 'a@example.com' }), /not a valid URL/);
  assert.throws(() => email.smtpSettings({ SEGMENTRA_SMTP_URL: 'smtp://m.example.com', SEGMENTRA_SMTP_FROM: 'a@example.com\r\nBcc: x@evil.example' }), /single line/);
  const starttls = email.smtpSettings({ SEGMENTRA_SMTP_URL: 'smtp://u:p@mail.example.com:587', SEGMENTRA_SMTP_FROM: 'Segmentra <s@example.com>' });
  assert.deepEqual([starttls.secure, starttls.requireTls], [false, true]);
  const implicit = email.smtpSettings({ SEGMENTRA_SMTP_URL: 'smtps://mail.example.com:465', SEGMENTRA_SMTP_FROM: 's@example.com' });
  assert.deepEqual([implicit.secure, implicit.requireTls], [true, false]);
  const plain = email.smtpSettings({ SEGMENTRA_SMTP_URL: 'smtp://relay.internal:25', SEGMENTRA_SMTP_FROM: 's@example.com', SEGMENTRA_SMTP_ALLOW_PLAINTEXT: 'true' });
  assert.equal(plain.requireTls, false);
});

test('recipients: string, comma list or array; invalid addresses and header injection refused', () => {
  assert.deepEqual(email.emailRecipients({ to: 'a@example.com' }), ['a@example.com']);
  assert.deepEqual(email.emailRecipients({ to: 'a@example.com, b@example.org ,a@example.com' }), ['a@example.com', 'b@example.org']);
  assert.deepEqual(email.emailRecipients({ email: ['ops@example.com'] }), ['ops@example.com']);
  assert.throws(() => email.emailRecipients({}), /not configured/);
  assert.throws(() => email.emailRecipients({ to: 'not-an-address' }), /Invalid email recipient/);
  assert.throws(() => email.emailRecipients({ to: 'a@example.com\r\nBcc: x@evil.example' }), /Invalid email recipient/);
  assert.throws(() => email.emailRecipients({ to: ['a@example.com', 'Eve <e@example.com>'] }), /Invalid email recipient/);
  assert.throws(() => email.emailRecipients({ to: Array.from({ length: 21 }, (_, i) => `u${i}@example.com`) }), /Too many/);
});

test('message: plain text, single-line subject, nested values rendered without markup', () => {
  const m = email.buildEmail({
    eventType: 'COMPLIANCE_DRIFT',
    subject: 'Firewall drift detected\r\nBcc: x@evil.example',
    body: { hostCount: 2, hostnames: ['web1', 'web2'], hosts: [{ hostname: 'web1', reason: null }], empty: null, message: 'line1\nline2' },
  });
  assert.ok(!/[\r\n]/.test(m.subject));
  assert.ok(m.subject.startsWith('[Segmentra] Firewall drift detected'));
  assert.match(m.text, /Event: COMPLIANCE_DRIFT/);
  assert.match(m.text, /hostnames: web1, web2/);
  assert.match(m.text, /- \{"hostname":"web1","reason":null\}/);
  assert.match(m.text, /message: line1 line2/);
  assert.ok(!/^empty:/m.test(m.text));
});

test('wiring: the email channel sends through services/email.ts and is validated when saved', () => {
  const svc = fs.readFileSync(new URL('../apps/api/src/services/notifications.ts', import.meta.url), 'utf8');
  assert.match(svc, /sendEmailNotification\(config, payload\)/);
  assert.ok(!/not implemented yet/.test(svc));
  const routes = fs.readFileSync(new URL('../apps/api/src/routes/notifications.ts', import.meta.url), 'utf8');
  assert.match(routes, /type === 'email'\) \(await import\('\.\.\/services\/email\.js'\)\)\.emailRecipients\(config\)/);
});
