import assert from 'node:assert/strict';
import { test } from 'node:test';
import { expandRuleLabel } from '../apps/api/dist/services/log-parser.js';

const rules = [
  { comment: 'Legacy service is closed', action: 'DENY', deploymentId: 'new' },
  { comment: 'Legacy service allowed once', action: 'ALLOW', deploymentId: 'new' },
  { comment: 'Legacy service old name', action: 'DENY', deploymentId: 'old' },
];

test('a cut-off rule name becomes the newest rule with the same action', () => {
  assert.equal(expandRuleLabel('Legacy serv', 'DENY', rules), 'Legacy service is closed');
  assert.equal(expandRuleLabel('Legacy serv', 'ALLOW', rules), 'Legacy service allowed once');
});

test('a cut-off name that fits several rules of one deployment is not guessed, and an exact name wins', () => {
  const same = [
    { comment: 'Allow web from LB', action: 'ALLOW', deploymentId: 'd' },
    { comment: 'Allow web from office', action: 'ALLOW', deploymentId: 'd' },
    { comment: 'Allow web', action: 'ALLOW', deploymentId: 'old' },
  ];
  assert.equal(expandRuleLabel('Allow web f', 'ALLOW', same), 'Allow web f');
  assert.equal(expandRuleLabel('Allow web', 'ALLOW', same), 'Allow web');
});

test('a name that matches nothing stays as it is, and no name stays empty', () => {
  assert.equal(expandRuleLabel('default', 'DENY', rules), 'default');
  assert.equal(expandRuleLabel(undefined, 'DENY', rules), null);
});
