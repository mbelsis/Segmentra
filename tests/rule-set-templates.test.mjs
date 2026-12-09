// Rule set templates: copying the rules of one or more templates into a draft policy version
// (POST /policy-versions/:id/rules/from-templates). Needs `npm run build`, no running API.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

process.env.DATABASE_URL ??= 'postgres://segmentra:segmentra@127.0.0.1:1/none';
process.env.JWT_SECRET ??= 'unit-test-secret-unit-test-secret-1234';
process.env.SEGMENTRA_KEK_B64 ??= Buffer.alloc(32, 7).toString('base64');

const DIST = new URL('../apps/api/dist/', import.meta.url);
const { ruleContentKey, templateRulesToAppend } = await import(new URL('services/template-engine.js', DIST));
const { pool } = await import(new URL('db/pool.js', DIST));
test.after(() => pool.end());

const TAG = '11111111-1111-4111-8111-111111111111';
const rule = (over = {}) => ({
  direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports: '443', source_type: 'CIDR', source_value: '10.1.0.0/24',
  log_mode: 'NONE', comment: null, use_policy_interface_scope: true, order_index: 0, ...over
});

test('the same rule is recognised whatever its position, comment or the spelling of its reference', () => {
  assert.equal(ruleContentKey(rule()), ruleContentKey(rule({ order_index: 9, comment: 'other words' })));
  assert.equal(
    ruleContentKey(rule({ source_type: 'TAG', source_value: TAG })),
    ruleContentKey(rule({ source_type: 'TAG', source_value: TAG.toUpperCase() }))
  );
  // a destination only counts for FORWARD rules
  assert.equal(ruleContentKey(rule()), ruleContentKey(rule({ destination_type: 'CIDR', destination_value: '10.9.0.0/24' })));
});

test('a different port, action, source, project flag, interface scope or log mode is a different rule', () => {
  const base = ruleContentKey(rule());
  for (const over of [
    { ports: '80' }, { action: 'DENY' }, { direction: 'OUT' }, { protocol: 'udp' }, { source_value: '10.2.0.0/24' }, { log_mode: 'ALL' },
    { use_policy_interface_scope: false, interface_scope_type: 'INTERFACE_NAMES', interface_scope_names: ['eth1'] }
  ]) assert.notEqual(ruleContentKey(rule(over)), base, JSON.stringify(over));
  const tag = rule({ source_type: 'TAG', source_value: TAG });
  assert.notEqual(ruleContentKey({ ...tag, source_same_project: true }), ruleContentKey(tag));
});

test('template rules go after the last rule of the version, in order, without duplicates', () => {
  const existing = [rule({ order_index: 3 }), rule({ order_index: 10, ports: '22' })];
  const fromTemplates = [
    rule({ ports: '9100', order_index: 0 }),
    rule({ ports: '443', order_index: 1 }),          // the version already has it
    rule({ ports: '873', order_index: 0 }),          // second template, same order index as the first
    rule({ ports: '9100', order_index: 1 })          // second template repeats the first one's rule
  ];
  const plan = templateRulesToAppend(existing, fromTemplates);
  assert.deepEqual(plan.rules.map((r) => [r.rule.ports, r.orderIndex]), [['9100', 11], ['873', 12]]);
  assert.equal(plan.skippedDuplicates, 2);
  // an empty version starts at 0
  assert.deepEqual(templateRulesToAppend([], [rule()]).rules.map((r) => r.orderIndex), [0]);
});

test('the endpoint edits drafts only, records the template authors as editors and writes an audit event', () => {
  const src = readFileSync(new URL('routes/policies/policy-rules.js', DIST), 'utf8');
  const start = src.indexOf("'/policy-versions/:versionId/rules/from-templates'");
  assert.ok(start > 0);
  const body = src.slice(start, src.indexOf("policyRulesRouter.put('/policy-rules/:ruleId'"));
  assert.match(body, /requireRole\('operator', 'admin'\)/);
  assert.match(body, /lockEditableVersion\(client, versionId\)/);
  assert.match(body, /templateEditors\(client, t\.id, t\)/);
  assert.match(body, /recordPolicyVersionEditor\(client, versionId, editor\)/);
  assert.match(body, /ruleReferenceExists/);
  assert.match(body, /POLICY_RULES_FROM_TEMPLATE/);
  // above the rule routes with a parameter, so "from-templates" is never read as something else
  assert.ok(start < src.indexOf("policyRulesRouter.put('/policy-rules/:ruleId'"));
});
