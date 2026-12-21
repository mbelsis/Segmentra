import { useState } from 'react';

import { api } from '../lib/api';
import { selectorText, type SelectorNames } from '../lib/selector-names';

type Scope = { type?: string | null; roles?: string[] | null; names?: string[] | null };

function scopeText(s: Scope): string {
  if (s.type === 'INTERFACE_ROLE') return `role ${(s.roles ?? []).join(', ') || '(none)'}`;
  if (s.type === 'INTERFACE_NAME') return `interface ${(s.names ?? []).join(', ') || '(none)'}`;
  return 'all interfaces';
}

/** "role data, backup" / "interface eth0" / "all interfaces". */
export function InterfaceScopeText(props: Scope) {
  return <>{scopeText(props)}</>;
}

const badge = { marginLeft: 6, padding: '0 6px', borderRadius: 8, fontSize: 11, background: '#f0ebe2', color: '#5c4633', border: '1px solid #d4c9b8', whiteSpace: 'nowrap' as const };

/**
 * The rules of a version as a reviewer needs them: names instead of ids, "same project only", the interfaces a rule
 * applies to when it does not follow the policy's scope, and logging. Read-only.
 */
export function ReviewRulesTable({ rules, names, policyScope }: { rules: any[]; names: SelectorNames; policyScope: Scope }) {
  return (
    <table className="data-table">
      <thead>
        <tr>
          <th>#</th><th>Direction</th><th>Action</th><th>Protocol</th><th>Ports</th><th>Source</th><th>Destination</th><th>Interfaces</th><th>Log</th><th>Comment</th>
        </tr>
      </thead>
      <tbody>
        {rules.map((r) => {
          const ownScope = r.use_policy_interface_scope === false && r.interface_scope_type;
          return (
            <tr key={r.id}>
              <td>{r.order_index}</td>
              <td><code>{r.direction}</code></td>
              <td style={{ fontWeight: 600, color: r.action === 'ALLOW' ? '#5a7a3a' : '#a63d2f' }}>{r.action}</td>
              <td><code>{r.protocol}</code></td>
              <td>{r.ports || (r.protocol === 'tcp' || r.protocol === 'udp' ? 'all ports' : '-')}</td>
              <td>
                {selectorText(r.source_type, r.source_value, names, ' ')}
                {r.source_type === 'TAG' && (
                  r.source_same_project === true
                    ? <span style={badge} title="Only the hosts with this tag in the same project as the host the rule is deployed on">same project only</span>
                    : <span style={{ ...badge, background: 'transparent', border: 'none', color: '#97846c' }} title="Every host with this tag, in any project">all projects</span>
                )}
              </td>
              <td>{r.destination_type ? selectorText(r.destination_type, r.destination_value, names, ' ') : '-'}</td>
              <td style={{ fontSize: 12 }}>
                {ownScope
                  ? <strong title="This rule has its own interface scope">{scopeText({ type: r.interface_scope_type, roles: r.interface_scope_roles, names: r.interface_scope_names })}</strong>
                  : <span style={{ color: '#97846c' }} title={`The policy's scope: ${scopeText(policyScope)}`}>policy scope</span>}
              </td>
              <td style={{ fontSize: 12 }}>{r.log_mode && r.log_mode !== 'NONE' ? (r.log_mode === 'LOG_RATE_LIMITED' ? 'rate-limited' : 'log') : '-'}</td>
              <td>{r.comment || '-'}</td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

/**
 * What a version's approval covers besides its own rules: the add-on switch and the base policy set, with the base
 * version a deployment created now would use and its rules to read. `version` carries the fields the approval queue
 * and the version GET return (policy_set_is_addon, base_policy_set_*, base_version_*, base_rule_count).
 */
export function LayerNotice({ version, names }: { version: any; names: SelectorNames }) {
  const [baseRules, setBaseRules] = useState<any[] | null>(null);
  const [baseScope, setBaseScope] = useState<Scope>({});
  const [loadError, setLoadError] = useState('');
  const baseVersionId: string | null = version.base_version_id ?? null;

  async function loadBase() {
    if (!baseVersionId || baseRules) return;
    setLoadError('');
    try {
      const [r, v] = await Promise.all([api.rules(baseVersionId), api.version(baseVersionId)]);
      setBaseScope({ type: v.version.interface_scope_type, roles: v.version.interface_scope_roles, names: v.version.interface_scope_names });
      setBaseRules((r.rules || []).slice().sort((a: any, b: any) => a.order_index - b.order_index));
    } catch (e: any) {
      setLoadError(String(e?.message || e));
    }
  }

  if (!version.policy_set_is_addon && !version.base_policy_set_id) return null;
  return (
    <div style={{ padding: 12, marginBottom: 12, background: '#fff8e6', border: '1px solid #e8d49a', borderRadius: 8, fontSize: 13, color: '#5c4633' }}>
      {version.policy_set_is_addon && (
        <div>
          <strong>Add-on policy.</strong> These rules are not deployed by themselves: they are added to every server in the policy set's scope, after the rules of that server's own policy.
        </div>
      )}
      {version.base_policy_set_id && (
        <div>
          <strong>Builds on "{version.base_policy_set_name ?? 'another policy set'}"</strong>
          {baseVersionId ? (
            <>
              {' '}v{version.base_version_number} ({version.base_rule_count} {version.base_rule_count === 1 ? 'rule' : 'rules'}), applied before these rules on every server.
              Approving this version approves that combination for the servers in this policy set's scope.
              <details style={{ marginTop: 8 }} onToggle={(e) => { if ((e.target as HTMLDetailsElement).open) loadBase(); }}>
                <summary style={{ cursor: 'pointer', fontWeight: 600 }}>Show the base rules</summary>
                <div style={{ marginTop: 8, background: '#fff', borderRadius: 6 }}>
                  {loadError
                    ? <div style={{ color: '#a63d2f', padding: 8 }}>{loadError}</div>
                    : !baseRules
                      ? <div style={{ padding: 8, color: '#78644e' }}>Loading...</div>
                      : baseRules.length === 0
                        ? <div style={{ padding: 8, color: '#97846c' }}>The base version has no rules.</div>
                        : <ReviewRulesTable rules={baseRules} names={names} policyScope={baseScope} />}
                </div>
                {baseRules && (
                  <div style={{ fontSize: 12, color: '#97846c', marginTop: 4 }}>
                    The base policy's own scope: <InterfaceScopeText {...baseScope} />. A newer approved version of the base replaces this one at the next deployment.
                  </div>
                )}
              </details>
            </>
          ) : (
            <>, which has no approved version yet. This version cannot be deployed until one is approved.</>
          )}
        </div>
      )}
    </div>
  );
}
