import { pool } from '../db/pool.js';
import { PolicySetNameTakenError, assertPolicySetNameAvailable, recordPolicyVersionEditor } from '../lib/policy-editors.js';
import { ruleReferenceExists } from '../lib/rule-references.js';
import { normalizePorts, normalizeReferenceValue, ruleCommentSchema, validateRuleSemantics } from '../lib/rule-validation.js';
import { isValidCidr, isValidPortSpec } from './ip-utils.js';

export class TopologyValidationError extends Error {
  constructor(public code: string, message: string, public details?: unknown) {
    super(message);
    this.name = 'TopologyValidationError';
  }
}

const ENDPOINT_TYPES = new Set(['CIDR', 'TAG', 'VLAN', 'HOST']);
const PROTOCOLS = new Set(['tcp', 'udp', 'icmp', 'any']);
const DIRECTIONS = new Set(['IN', 'OUT', 'BOTH']);
const ACTIONS = new Set(['ALLOW', 'DENY']);

/** Generated comments follow the rule-comment rules (no quotes/backslashes/$/backticks/line breaks, at most 255 chars). */
export function topologyRuleComment(text: string): string {
  return String(text).replace(/["\\\r\n`$']/g, ' ').replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 255);
}

type Db = { query: (text: string, params?: any[]) => Promise<{ rows: any[] }> };

/**
 * Everyone who shaped the flows of a topology view: the actors of the TOPOLOGY_FLOW_CREATE audit events of the
 * current flows (flows have no author column and cannot be edited, only created and deleted; the event is written in
 * the same transaction as the flow) and of every TOPOLOGY_FLOW_DELETE on the view (removing a flow, a DENY for
 * instance, changes what is generated as much as adding one). A flow without a create event (created before the
 * events existed) is attributed to the view's creator. They become editors of the generated version: its rules are
 * their work, whoever generates it.
 */
export async function topologyFlowAuthors(db: Db, topologyViewId: string, flowIds: string[], viewCreatedBy: string | null | undefined): Promise<string[]> {
  const { rows } = await db.query(
    `SELECT DISTINCT actor_user_id::text AS id, action, metadata->>'flowId' AS flow_id FROM audit_events
      WHERE entity_type = 'topology_view' AND entity_id = $1::uuid
        AND ((action = 'TOPOLOGY_FLOW_CREATE' AND metadata->>'flowId' = ANY($2::text[])) OR action = 'TOPOLOGY_FLOW_DELETE')`,
    [topologyViewId, flowIds.map(String)]
  );
  const attributed = new Set(rows.filter((r: any) => !!r.id && r.action === 'TOPOLOGY_FLOW_CREATE').map((r: any) => String(r.flow_id)));
  const ids = rows.map((r: any) => r.id).filter((x: unknown): x is string => !!x).map(String);
  if (viewCreatedBy && flowIds.some((f) => !attributed.has(String(f)))) ids.push(String(viewCreatedBy));
  return [...new Set(ids)];
}

/** Re-validate stored flows (older rows may pre-date API validation). */
function validateFlow(flow: any): string | null {
  if (!ENDPOINT_TYPES.has(flow.source_type)) return 'invalid_source_type';
  if (!ENDPOINT_TYPES.has(flow.target_type)) return 'invalid_target_type';
  if (!PROTOCOLS.has(flow.protocol)) return 'invalid_protocol';
  if (!DIRECTIONS.has(flow.direction)) return 'invalid_direction';
  if (!ACTIONS.has(flow.action)) return 'invalid_action';
  if (flow.source_type === 'CIDR' && !isValidCidr(flow.source_value)) return 'invalid_source_cidr';
  if (flow.target_type === 'CIDR' && !isValidCidr(flow.target_value)) return 'invalid_target_cidr';
  if (flow.ports) {
    if (flow.protocol !== 'tcp' && flow.protocol !== 'udp') return 'ports_require_tcp_or_udp';
    if (!isValidPortSpec(flow.ports)) return 'invalid_ports';
  }
  return null;
}

/**
 * Turn a topology view into a single HOST_LIST policy set (DRAFT version).
 *
 * Flow semantics (source -> target):
 *  - direction IN:   enforce at the target — an inbound rule (remote = source) applied to the target's hosts.
 *  - direction OUT:  enforce at the source — an outbound rule (remote = target) applied to the source's hosts.
 *  - direction BOTH: both of the above.
 *
 * Hosts that enforce a rule (TAG members, VLAN members, or the HOST itself) are attached to the
 * HOST_LIST policy set via policy_set_hosts. CIDR endpoints are external and never attached.
 * Limitation: all rules live in one policy set, so every attached host receives every rule; an
 * inbound rule meant for the target is also present on source hosts (and vice-versa). Split the
 * topology into several views if per-endpoint isolation is required.
 */
export async function generatePoliciesFromTopology(
  topologyViewId: string,
  userId: string,
  policySetName?: string
): Promise<{ policySetId: string; versionId: string; rulesCreated: number; hostsAttached: number; warnings: string[] }> {
  const warnings: string[] = [];
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    // The view row is locked for the whole transaction and flow writes lock it too (routes/topology.ts), so the
    // flows read here and their authors (audit events written with each flow) belong together.
    const { rows: viewRows } = await client.query(`SELECT name, created_by FROM topology_views WHERE id = $1 FOR UPDATE`, [topologyViewId]);
    if (!viewRows[0]) throw new TopologyValidationError('not_found', 'Topology view not found');
    const viewName = viewRows[0].name || 'Topology';

    // Get all flows for this topology
    const { rows: flows } = await client.query(
      `SELECT * FROM topology_flows WHERE topology_view_id = $1 ORDER BY created_at ASC`,
      [topologyViewId]
    );

    if (flows.length === 0) {
      throw new TopologyValidationError('no_flows', 'No flows defined in this topology view');
    }

    const invalid = flows
      .map((f: any) => ({ flowId: f.id, error: validateFlow(f) }))
      .filter((f: { error: string | null }) => f.error !== null);
    if (invalid.length > 0) {
      throw new TopologyValidationError('invalid_flows', 'One or more flows are invalid; fix or delete them first', invalid);
    }

    // Create a single policy set for the entire topology — scope HOST_LIST (most flexible)
    const setName = (policySetName || `Topology: ${viewName}`).slice(0, 200);
    try {
      await assertPolicySetNameAvailable(client, setName);
    } catch (e) {
      if (e instanceof PolicySetNameTakenError) throw new TopologyValidationError(e.code, e.message);
      throw e;
    }
    const { rows: ps } = await client.query(
      `INSERT INTO policy_sets (name, description, scope_type, created_by)
       VALUES ($1, $2, 'HOST_LIST', $3) RETURNING *`,
      [setName, `Generated from topology view "${viewName}" with ${flows.length} flows`, userId]
    );
    const policySetId = ps[0].id;

    // Create a single version with all rules
    const { rows: v } = await client.query(
      `INSERT INTO policy_versions (policy_set_id, version_number, status, change_summary, created_by, interface_scope_type)
       VALUES ($1, 1, 'DRAFT', $2, $3, 'ALL_INTERFACES') RETURNING *`,
      [policySetId, `Generated from topology: ${flows.length} flows decomposed into firewall rules`, userId]
    );
    const versionId = v[0].id;
    await recordPolicyVersionEditor(client, versionId, userId);
    // Separation of duties: the rules come from the flows, so whoever drew a flow may not approve the version.
    const flowAuthors = await topologyFlowAuthors(client, topologyViewId, flows.map((f: any) => String(f.id)), viewRows[0].created_by);
    for (const author of flowAuthors) await recordPolicyVersionEditor(client, versionId, author);

    let ruleIndex = 0;
    // Every generated rule goes through the same validation as a rule created through the API.
    const ruleProblems: Array<{ flowId: string; problems: string[] }> = [];
    async function insertGeneratedRule(flow: any, direction: 'IN' | 'OUT', remoteType: string, remoteValue: string, ports: string | null, logMode: string, comment: string) {
      const problems = validateRuleSemantics({
        protocol: flow.protocol, ports, sourceType: remoteType, sourceValue: remoteValue, direction, destinationType: null, destinationValue: null
      });
      if (!ruleCommentSchema.safeParse(comment).success) problems.push('generated comment is not a valid rule comment');
      if (!problems.length && !(await ruleReferenceExists(remoteType, remoteValue, client))) problems.push(`${remoteType} ${remoteValue} does not exist`);
      if (problems.length) {
        ruleProblems.push({ flowId: flow.id, problems });
        return;
      }
      await client.query(
        `INSERT INTO policy_rules (policy_version_id, order_index, direction, action, protocol, ports, source_type, source_value, log_mode, comment)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
        [versionId, ruleIndex++, direction, flow.action, flow.protocol, ports, remoteType, normalizeReferenceValue(remoteType, remoteValue), logMode, comment]
      );
    }

    // Helper: resolve entity name for comments
    async function entityLabel(type: string, value: string): Promise<string> {
      if (type === 'TAG') {
        const { rows } = await client.query(`SELECT name FROM tags WHERE id = $1`, [value]);
        return rows[0] ? `TAG:${rows[0].name}` : `TAG:${value}`;
      }
      if (type === 'VLAN') {
        const { rows } = await client.query(`SELECT name, vlan_tag FROM vlans WHERE id = $1`, [value]);
        return rows[0] ? `VLAN ${rows[0].vlan_tag}:${rows[0].name}` : `VLAN:${value}`;
      }
      if (type === 'HOST') {
        const { rows } = await client.query(`SELECT hostname FROM hosts WHERE id = $1`, [value]);
        return rows[0] ? `HOST:${rows[0].hostname}` : `HOST:${value}`;
      }
      return `${type}:${value}`;
    }

    // Helper: managed hosts that make up an endpoint (enforcement points for the rule)
    async function endpointHostIds(type: string, value: string): Promise<string[]> {
      if (type === 'HOST') {
        const { rows } = await client.query(`SELECT id FROM hosts WHERE id = $1`, [value]);
        return rows.map((r: any) => r.id);
      }
      if (type === 'TAG') {
        const { rows } = await client.query(`SELECT host_id AS id FROM host_tags WHERE tag_id = $1`, [value]);
        return rows.map((r: any) => r.id);
      }
      if (type === 'VLAN') {
        const { rows } = await client.query(`SELECT id FROM hosts WHERE vlan_id = $1`, [value]);
        return rows.map((r: any) => r.id);
      }
      return [];
    }

    const attachHosts = new Set<string>();

    for (const flow of flows) {
      const srcLabel = await entityLabel(flow.source_type, flow.source_value);
      const tgtLabel = await entityLabel(flow.target_type, flow.target_value);
      const ports = flow.ports ? normalizePorts(String(flow.ports).trim()) : null;
      const portDesc = ports ? `${flow.protocol.toUpperCase()}/${ports}` : flow.protocol.toUpperCase();
      const flowComment = flow.comment || `${srcLabel} → ${tgtLabel} (${portDesc})`;
      const logMode = flow.action === 'DENY' ? 'LOG' : 'NONE';

      if (flow.direction === 'IN' || flow.direction === 'BOTH') {
        // IN rule: traffic arriving at the target from the source
        await insertGeneratedRule(flow, 'IN', flow.source_type, flow.source_value, ports, logMode, topologyRuleComment(`IN: ${flowComment}`));
        const ids = await endpointHostIds(flow.target_type, flow.target_value);
        if (flow.target_type !== 'CIDR' && ids.length === 0) {
          warnings.push(`No managed hosts found for target ${tgtLabel}; inbound rule has no enforcing host yet`);
        }
        ids.forEach((id) => attachHosts.add(id));
      }

      if (flow.direction === 'OUT' || flow.direction === 'BOTH') {
        // OUT rule: traffic leaving the source toward the target
        await insertGeneratedRule(flow, 'OUT', flow.target_type, flow.target_value, ports, logMode, topologyRuleComment(`OUT: ${flowComment}`));
        const ids = await endpointHostIds(flow.source_type, flow.source_value);
        if (flow.source_type !== 'CIDR' && ids.length === 0) {
          warnings.push(`No managed hosts found for source ${srcLabel}; outbound rule has no enforcing host yet`);
        }
        ids.forEach((id) => attachHosts.add(id));
      }
    }

    if (ruleProblems.length) {
      throw new TopologyValidationError('invalid_flows', 'One or more flows produce rules the API would refuse; fix or delete them first', ruleProblems);
    }

    for (const hostId of attachHosts) {
      await client.query(
        `INSERT INTO policy_set_hosts (policy_set_id, host_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
        [policySetId, hostId]
      );
    }
    if (attachHosts.size === 0) {
      warnings.push('No managed hosts were attached to the generated HOST_LIST policy set; add hosts before deploying');
    }

    await client.query(
      `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
       VALUES ($1, 'TOPOLOGY_GENERATE', 'topology_view', $2, $3)`,
      [userId, topologyViewId, JSON.stringify({ policySetId, versionId, rulesCreated: ruleIndex, flowCount: flows.length, hostsAttached: attachHosts.size, flowAuthors })]
    );

    await client.query('COMMIT');
    return { policySetId, versionId, rulesCreated: ruleIndex, hostsAttached: attachHosts.size, warnings };
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

export async function autoDiscoverTopology(): Promise<{
  nodes: Array<{ id: string; type: string; label: string; data: any }>;
  edges: Array<{ source: string; target: string; data: any }>;
}> {
  const nodes: Array<{ id: string; type: string; label: string; data: any }> = [];
  const edges: Array<{ source: string; target: string; data: any }> = [];

  // Get all tags with hosts
  const { rows: tags } = await pool.query(
    `SELECT t.id, t.name, COUNT(ht.host_id) as host_count
     FROM tags t LEFT JOIN host_tags ht ON ht.tag_id = t.id
     GROUP BY t.id, t.name HAVING COUNT(ht.host_id) > 0`
  );
  for (const tag of tags) {
    nodes.push({ id: `tag-${tag.id}`, type: 'TAG', label: tag.name, data: { hostCount: parseInt(tag.host_count) } });
  }

  // Get all VLANs with hosts
  const { rows: vlans } = await pool.query(
    `SELECT v.id, v.name, v.vlan_tag, v.subnet, COUNT(h.id) as host_count
     FROM vlans v LEFT JOIN hosts h ON h.vlan_id = v.id
     GROUP BY v.id, v.name, v.vlan_tag, v.subnet HAVING COUNT(h.id) > 0`
  );
  for (const vlan of vlans) {
    nodes.push({ id: `vlan-${vlan.id}`, type: 'VLAN', label: `VLAN ${vlan.vlan_tag}: ${vlan.name}`, data: { subnet: vlan.subnet, hostCount: parseInt(vlan.host_count) } });
  }

  // Discover connections from deployed policies
  const { rows: deployedRules } = await pool.query(
    `SELECT DISTINCT pr.source_type, pr.source_value, pr.direction, pr.action, pr.protocol, pr.ports,
            ps.scope_type, ps.scope_tag_id, ps.scope_vlan_id
     FROM policy_rules pr
     JOIN policy_versions pv ON pv.id = pr.policy_version_id
     JOIN policy_sets ps ON ps.id = pv.policy_set_id
     WHERE pv.status = 'DEPLOYED'`
  );

  for (const rule of deployedRules) {
    let targetNodeId = '';
    if (rule.scope_type === 'TAG' && rule.scope_tag_id) targetNodeId = `tag-${rule.scope_tag_id}`;
    else if (rule.scope_type === 'VLAN' && rule.scope_vlan_id) targetNodeId = `vlan-${rule.scope_vlan_id}`;
    else continue;

    let sourceNodeId = '';
    if (rule.source_type === 'TAG') sourceNodeId = `tag-${rule.source_value}`;
    else if (rule.source_type === 'VLAN') sourceNodeId = `vlan-${rule.source_value}`;
    else continue;

    edges.push({
      source: sourceNodeId,
      target: targetNodeId,
      data: { action: rule.action, protocol: rule.protocol, ports: rule.ports, direction: rule.direction },
    });
  }

  return { nodes, edges };
}
