import net from 'node:net';

import { pool } from '../db/pool.js';
import {
  directionSchema,
  protocolSchema,
  ruleCommentSchema,
  sourceTypeSchema,
  validateRuleSemantics,
} from '../lib/rule-validation.js';
import { cidrContains } from './ip-utils.js';
import { COMPILER_PROTOCOLS, type CommunicationFlow } from './log-parser.js';
import { createDraftVersion, insertRule, loadVersionRules, lockPolicySetAndGetBase } from './policy-version-clone.js';
import { availablePolicySetName, recordPolicyVersionEditor } from '../lib/policy-editors.js';

// Well-known service ports for confidence scoring
const KNOWN_SERVICE_PORTS: Record<number, string> = {
  22: 'SSH', 53: 'DNS', 80: 'HTTP', 443: 'HTTPS',
  3306: 'MySQL', 5432: 'PostgreSQL', 6379: 'Redis',
  8080: 'HTTP-Alt', 8443: 'HTTPS-Alt', 25: 'SMTP',
  110: 'POP3', 143: 'IMAP', 993: 'IMAPS', 995: 'POP3S',
  3389: 'RDP', 5900: 'VNC', 27017: 'MongoDB',
};

interface RecommendedRule {
  direction: 'IN' | 'OUT';
  action: 'ALLOW';
  protocol: string;
  ports: string | null;
  sourceType: string;
  sourceValue: string;
  comment: string;
  confidence: number;
  flowCount: number;
  /** Informational only (never used as the rule source): inventory context of the observed address. */
  context?: string;
}

// Helper: check if IP matches a CIDR range (IPv4 and IPv6)
function ipMatchesCidr(ip: string, cidr: string): boolean {
  return cidrContains(cidr, ip.split('/')[0]);
}

type ResolvedSource = { type: 'HOST' | 'CIDR'; value: string; label: string; context?: string; inInventory: boolean };

/**
 * The narrowest source that matches exactly the observed address, as the compiler resolves it:
 *  - HOST only when the address IS that host's mgmt_ip (a HOST source compiles to the mgmt_ip, nothing else)
 *  - otherwise the address itself as a /32 (IPv4) or /128 (IPv6) CIDR.
 * Never widened to a TAG or VLAN automatically: those compile to the mgmt_ip of every member host,
 * which may be far broader than what was observed and may not even contain the observed address
 * (an interface address or a VLAN-subnet device without inventory entry). Inventory context
 * (interface owner, tags, VLAN) only goes into the comment/context.
 */
export async function resolveIpToEntity(rawIp: string): Promise<ResolvedSource | null> {
  const ip = String(rawIp ?? '').trim();
  if (!net.isIP(ip)) return null;
  const hostCidr = `${ip}/${ip.includes(':') ? 128 : 32}`;

  const { rows: hosts } = await pool.query(
    `SELECT h.id, h.hostname FROM hosts h WHERE h.mgmt_ip = $1::inet AND h.enabled = true ORDER BY h.hostname, h.id LIMIT 1`,
    [ip]
  );
  if (hosts[0]) {
    const tags = await hostTagNames(hosts[0].id);
    return {
      type: 'HOST',
      value: hosts[0].id,
      label: `HOST:${hosts[0].hostname}`,
      context: tags.length ? `host ${hosts[0].hostname}, tags ${tags.join(', ')}` : `host ${hosts[0].hostname}`,
      inInventory: true,
    };
  }

  const context: string[] = [];
  const { rows: ifaces } = await pool.query(
    `SELECT hi.host_id, h.hostname, hi.name FROM host_interfaces hi
     JOIN hosts h ON h.id = hi.host_id
     WHERE host(hi.ip_address) = $1 AND h.enabled = true ORDER BY h.hostname LIMIT 1`,
    [ip]
  );
  if (ifaces[0]) {
    const tags = await hostTagNames(ifaces[0].host_id);
    context.push(`interface ${ifaces[0].name} of ${ifaces[0].hostname}${tags.length ? ` (tags ${tags.join(', ')})` : ''}`);
  }
  const { rows: vlans } = await pool.query(`SELECT id, name, subnet FROM vlans WHERE subnet IS NOT NULL ORDER BY vlan_tag ASC, id ASC`);
  const vlan = vlans.find((v: any) => v.subnet && ipMatchesCidr(ip, String(v.subnet)));
  if (vlan) context.push(`in VLAN ${vlan.name}`);

  return {
    type: 'CIDR',
    value: hostCidr,
    label: `CIDR:${hostCidr}`,
    context: context.length ? context.join(', ') : undefined,
    inInventory: !!ifaces[0],
  };
}

const RESOLVE_CHUNK = 5000;

/**
 * resolveIpToEntity for many addresses at once: the same result per address, with a fixed number of queries
 * per RESOLVE_CHUNK addresses (hosts, interfaces, tags) plus one for the VLANs, instead of three to four per
 * address. Addresses that are not IP addresses are left out of the map.
 */
export async function resolveIpsToEntities(rawIps: Iterable<string>): Promise<Map<string, ResolvedSource>> {
  const ips = [...new Set([...rawIps].map((v) => String(v ?? '').trim()).filter((v) => net.isIP(v)))];
  const out = new Map<string, ResolvedSource>();
  if (ips.length === 0) return out;

  const { rows: vlans } = await pool.query(`SELECT id, name, subnet FROM vlans WHERE subnet IS NOT NULL ORDER BY vlan_tag ASC, id ASC`);

  for (let start = 0; start < ips.length; start += RESOLVE_CHUNK) {
    const chunk = ips.slice(start, start + RESOLVE_CHUNK);
    const { rows: hostRows } = await pool.query(
      `SELECT DISTINCT ON (i.ip) i.ip, h.id, h.hostname
         FROM unnest($1::text[]) AS i(ip)
         JOIN hosts h ON h.mgmt_ip = i.ip::inet AND h.enabled = true
        ORDER BY i.ip, h.hostname, h.id`,
      [chunk]
    );
    const hostByIp = new Map<string, { id: string; hostname: string }>(hostRows.map((r: any) => [String(r.ip), { id: String(r.id), hostname: String(r.hostname) }]));
    const rest = chunk.filter((ip) => !hostByIp.has(ip));
    const { rows: ifaceRows } = rest.length
      ? await pool.query(
          `SELECT DISTINCT ON (i.ip) i.ip, hi.host_id, h.hostname, hi.name
             FROM unnest($1::text[]) AS i(ip)
             JOIN host_interfaces hi ON host(hi.ip_address) = i.ip
             JOIN hosts h ON h.id = hi.host_id AND h.enabled = true
            ORDER BY i.ip, h.hostname`,
          [rest]
        )
      : { rows: [] as any[] };
    const ifaceByIp = new Map<string, { hostId: string; hostname: string; name: string }>(
      ifaceRows.map((r: any) => [String(r.ip), { hostId: String(r.host_id), hostname: String(r.hostname), name: String(r.name) }])
    );

    const hostIds = [...new Set([...[...hostByIp.values()].map((h) => h.id), ...[...ifaceByIp.values()].map((i) => i.hostId)])];
    const tagsByHost = new Map<string, string[]>();
    if (hostIds.length) {
      const { rows: tagRows } = await pool.query(
        `SELECT ht.host_id, t.name FROM tags t JOIN host_tags ht ON ht.tag_id = t.id
          WHERE ht.host_id = ANY($1::uuid[]) ORDER BY ht.host_id, t.name ASC`,
        [hostIds]
      );
      for (const r of tagRows as any[]) {
        const list = tagsByHost.get(String(r.host_id)) ?? [];
        if (list.length < 5) list.push(String(r.name));
        tagsByHost.set(String(r.host_id), list);
      }
    }

    for (const ip of chunk) {
      const host = hostByIp.get(ip);
      if (host) {
        const tags = tagsByHost.get(host.id) ?? [];
        out.set(ip, {
          type: 'HOST',
          value: host.id,
          label: `HOST:${host.hostname}`,
          context: tags.length ? `host ${host.hostname}, tags ${tags.join(', ')}` : `host ${host.hostname}`,
          inInventory: true,
        });
        continue;
      }
      const hostCidr = `${ip}/${ip.includes(':') ? 128 : 32}`;
      const context: string[] = [];
      const iface = ifaceByIp.get(ip);
      if (iface) {
        const tags = tagsByHost.get(iface.hostId) ?? [];
        context.push(`interface ${iface.name} of ${iface.hostname}${tags.length ? ` (tags ${tags.join(', ')})` : ''}`);
      }
      const vlan = vlans.find((v: any) => v.subnet && ipMatchesCidr(ip, String(v.subnet)));
      if (vlan) context.push(`in VLAN ${vlan.name}`);
      out.set(ip, {
        type: 'CIDR',
        value: hostCidr,
        label: `CIDR:${hostCidr}`,
        context: context.length ? context.join(', ') : undefined,
        inInventory: !!iface,
      });
    }
  }
  return out;
}

/** A tcp/udp port a rule can name (1-65535). Port 0 and a missing port are not. */
export function isRulePort(port: unknown): port is number {
  return typeof port === 'number' && Number.isInteger(port) && port >= 1 && port <= 65535;
}

/** True when a rule's port list ("80", "80,443", "8000-9000"; empty = every port) contains the port. */
export function rulePortsCover(ports: string | null | undefined, port: number | null): boolean {
  const list = String(ports ?? '').replace(/\s+/g, '');
  if (list === '') return true;
  if (port === null) return false; // a rule limited to ports does not cover traffic without one
  for (const part of list.split(',')) {
    const m = /^(\d+)(?:-(\d+))?$/.exec(part);
    if (!m) continue;
    const lo = Number(m[1]);
    const hi = m[2] === undefined ? lo : Number(m[2]);
    if (port >= lo && port <= hi) return true;
  }
  return false;
}

type DeployedRuleRow = { action?: string; direction?: string | null; protocol?: string; ports?: string | null; source_type?: string; source_value?: string; interfaces?: string[] | null };

/**
 * True when an ALLOW rule of the host's current ruleset already allows the observed traffic: same direction (or
 * BOTH), same protocol (or any), the same source, and a port list that contains the port. DENY rules never count.
 * `interfaces` of a rule: the interface names it is limited to (absent / null = every interface); it then covers only
 * traffic seen on those interfaces.
 */
export function coveredByDeployedRule(
  rules: DeployedRuleRow[],
  observed: { direction: string; protocol: string; port: number | null; sourceType: string; sourceValue: string; interfaces?: string[] }
): boolean {
  const value = String(observed.sourceValue).trim().toLowerCase();
  return rules.some((r) => {
    if (String(r.action ?? '').toUpperCase() !== 'ALLOW') return false;
    const dir = r.direction ?? 'IN';
    if (dir !== observed.direction && dir !== 'BOTH') return false;
    if (r.protocol !== observed.protocol && r.protocol !== 'any') return false;
    if (r.source_type !== observed.sourceType) return false;
    if (String(r.source_value ?? '').trim().toLowerCase() !== value) return false;
    if (r.interfaces) {
      const seen = observed.interfaces ?? [];
      if (seen.length === 0 || !seen.every((i) => r.interfaces!.includes(i))) return false;
    }
    return rulePortsCover(r.ports, observed.port);
  });
}

/** The host's interface names a stored rule is limited to (its own scope, else its version's); null = all of them. */
export function ruleInterfaceNames(
  rule: {
    use_policy_interface_scope?: boolean | null; interface_scope_type?: string | null; interface_scope_roles?: string[] | null; interface_scope_names?: string[] | null;
    version_scope_type?: string | null; version_scope_roles?: string[] | null; version_scope_names?: string[] | null;
  },
  hostInterfaces: Array<{ name: string; role: string | null }>
): string[] | null {
  const own = rule.use_policy_interface_scope === false && rule.interface_scope_type;
  const type = own ? rule.interface_scope_type : rule.version_scope_type;
  const names = (own ? rule.interface_scope_names : rule.version_scope_names) ?? [];
  const roles = (own ? rule.interface_scope_roles : rule.version_scope_roles) ?? [];
  if (type === 'INTERFACE_NAME') return names;
  if (type === 'INTERFACE_ROLE') return hostInterfaces.filter((i) => i.role !== null && roles.includes(i.role)).map((i) => i.name);
  return null;
}

async function hostTagNames(hostId: string): Promise<string[]> {
  const { rows } = await pool.query(
    `SELECT t.name FROM tags t JOIN host_tags ht ON ht.tag_id = t.id WHERE ht.host_id = $1 ORDER BY t.name ASC LIMIT 5`,
    [hostId]
  );
  return rows.map((r: any) => String(r.name));
}

/** Keep generated comments within the rule-comment rules (no quotes/backslashes/$/backticks, ≤255 chars). */
function safeComment(text: string): string {
  return text.replace(/["\\\r\n`$']/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 255);
}

/**
 * The same checks the policy-rules route applies to a rule before it is stored (lib/rule-validation),
 * so a recommendation can never put a rule into a policy version that the API itself would refuse.
 */
export function recommendedRuleProblems(rule: Partial<RecommendedRule>): string[] {
  const problems: string[] = [];
  if (!directionSchema.safeParse(rule.direction).success || (rule.direction !== 'IN' && rule.direction !== 'OUT')) {
    problems.push(`invalid direction '${rule.direction}'`);
  }
  if (rule.action !== 'ALLOW') problems.push(`invalid action '${rule.action}'`);
  if (!protocolSchema.safeParse(rule.protocol).success) problems.push(`protocol '${rule.protocol}' cannot be expressed in a policy rule`);
  if (!sourceTypeSchema.safeParse(rule.sourceType).success) problems.push(`invalid source type '${rule.sourceType}'`);
  if (rule.comment !== undefined && rule.comment !== null && !ruleCommentSchema.safeParse(rule.comment).success) {
    problems.push('comment contains characters that are not allowed');
  }
  problems.push(
    ...validateRuleSemantics({
      protocol: rule.protocol,
      ports: rule.ports ?? null,
      sourceType: rule.sourceType,
      sourceValue: rule.sourceValue,
      direction: rule.direction,
      destinationType: null,
      destinationValue: null,
    })
  );
  return problems;
}

/** `observedCount`: packets/connections observed for the whole rule (all of its flows), not for one flow. */
export function calculateConfidence(observedCount: number, isKnownPort: boolean, bothInInventory: boolean): number {
  let confidence = 50; // Base confidence

  // Higher confidence for well-known ports
  if (isKnownPort) confidence += 20;

  // Higher confidence for frequent flows
  if (observedCount >= 100) confidence += 15;
  else if (observedCount >= 10) confidence += 10;
  else if (observedCount >= 3) confidence += 5;

  // Higher confidence when both endpoints are in inventory
  if (bothInInventory) confidence += 15;

  return Math.min(confidence, 100);
}

function ruleKey(r: { direction: string; protocol: string; ports: string | null; sourceType: string; sourceValue: string }): string {
  return [r.direction, r.protocol, (r.ports ?? '').replace(/\s+/g, ''), r.sourceType, r.sourceValue].join('|');
}

export class RecommendationError extends Error {
  constructor(public code: string, message: string, public status = 400, public details?: Record<string, unknown>) {
    super(message);
    this.name = 'RecommendationError';
  }
}

/**
 * Build recommendations from an audit session and store them (with the audit event) in a
 * single transaction. Rules already present in another PENDING recommendation for the same
 * host are skipped; when nothing new remains no recommendation row is created.
 */
export async function generateRecommendations(
  auditSessionId: string,
  hostId: string,
  actorUserId: string | null = null
): Promise<{ recommendationId: string | null; ruleCount: number; avgConfidence: number; skippedDuplicates: number; warnings: string[] }> {
  // Get audit session flows
  const { rows: sessions } = await pool.query(
    `SELECT * FROM firewall_audit_sessions WHERE id = $1`,
    [auditSessionId]
  );
  if (!sessions[0]) throw new RecommendationError('audit_session_not_found', 'Audit session not found', 404);
  const session = sessions[0];
  if (session.host_id !== hostId) {
    throw new RecommendationError('host_mismatch', 'Audit session does not belong to this host');
  }

  if (!session.log_data?.flows || session.log_data.flows.length === 0) {
    throw new RecommendationError('no_flow_data', 'No flow data available for this audit session');
  }

  // Ignore reply traffic accepted by the baseline established/related rule — it is not a
  // service the host needs a rule for — as well as loopback/forwarded packets.
  // Protocols a policy rule cannot express (IGMP, GRE, ESP, ...) are skipped: a recommendation for
  // them could never be compiled.
  const flows: CommunicationFlow[] = (session.log_data.flows as CommunicationFlow[]).filter(
    (f) => !f.established && (f.direction === 'IN' || f.direction === 'OUT') && COMPILER_PROTOCOLS.has(String(f.protocol))
  );
  if (flows.length === 0) {
    throw new RecommendationError('no_flow_data', 'Only established/related reply traffic was observed; nothing to recommend');
  }

  const warnings: string[] = [];
  if (session.log_data.flowsTruncated) {
    const dropped = Number(session.log_data.droppedFlowEntries ?? 0);
    warnings.push(
      'The session saw more distinct flows than are kept' +
        (dropped > 0 ? ` (${dropped} log entries of further flows were only counted)` : '') +
        ': only the first flows seen were analysed, so traffic that started later in the session is missing from these recommendations. ' +
        'Do not treat them as the complete list of what the host needs.'
    );
  }

  // Rules of the ruleset that is on the host now: its latest successful deployment (each deployment replaces the
  // whole Segmentra ruleset), unless the expiry REMOVE action took it off again. Older deployments say nothing
  // about what is allowed today.
  const { rows: deployedRows } = await pool.query(
    `SELECT pr.*, pv.interface_scope_type AS version_scope_type, pv.interface_scope_roles AS version_scope_roles,
            pv.interface_scope_names AS version_scope_names
       FROM policy_rules pr JOIN policy_versions pv ON pv.id = pr.policy_version_id
      WHERE pr.policy_version_id = (
        SELECT CASE WHEN dh.expiry_status = 'REMOVED' THEN NULL ELSE d.policy_version_id END
          FROM deployment_hosts dh
          JOIN deployments d ON d.id = dh.deployment_id
         WHERE dh.host_id = $1 AND dh.status = 'SUCCEEDED'
         ORDER BY COALESCE(dh.applied_at, dh.finished_at, d.created_at) DESC, d.created_at DESC
         LIMIT 1)
      ORDER BY pr.order_index ASC, pr.id ASC`,
    [hostId]
  );

  const { rows: hostInterfaces } = await pool.query(`SELECT name, role FROM host_interfaces WHERE host_id = $1`, [hostId]);
  const deployedRules = deployedRows.map((r: any) => ({ ...r, interfaces: ruleInterfaceNames(r, hostInterfaces) }));

  const recommendedRules: RecommendedRule[] = [];

  // Group flows by destination port for consolidation
  const portGroups = new Map<string, CommunicationFlow[]>();
  let skippedNoPort = 0;
  for (const flow of flows) {
    // Ports only exist for tcp/udp; an icmp flow never carries one into a rule.
    const hasPorts = flow.protocol === 'tcp' || flow.protocol === 'udp';
    // A tcp/udp flow to port 0 or without a port cannot be named in a rule. It must never become a rule without
    // ports (which would allow every port): it is left out.
    if (hasPorts && !isRulePort(flow.destinationPort)) {
      skippedNoPort++;
      continue;
    }
    const key = `${flow.direction}:${flow.protocol}:${hasPorts ? flow.destinationPort : '*'}`;
    if (!portGroups.has(key)) portGroups.set(key, []);
    portGroups.get(key)!.push(flow);
  }
  if (skippedNoPort > 0) {
    warnings.push(`${skippedNoPort} tcp/udp flow(s) to port 0 or without a destination port were ignored: no rule can name such a port.`);
  }

  // One batched lookup for every observed peer address (not three to four queries per flow).
  const entities = await resolveIpsToEntities(flows.map((f) => (f.direction === 'IN' ? f.sourceIp : f.destinationIp)));

  for (const [key, groupFlows] of portGroups) {
    const [direction, protocol, portStr] = key.split(':');
    const port = portStr === '*' ? null : parseInt(portStr, 10);
    if (port !== null && !isRulePort(port)) continue;
    const isKnownPort = port !== null && KNOWN_SERVICE_PORTS[port] !== undefined;

    // Resolve source IPs to entities
    const sourceEntities = new Map<string, { entity: ResolvedSource; flows: CommunicationFlow[] }>();
    for (const flow of groupFlows) {
      const sourceIp = direction === 'IN' ? flow.sourceIp : flow.destinationIp;
      const entity = entities.get(String(sourceIp ?? '').trim());
      if (!entity) continue;

      const entityKey = `${entity.type}:${entity.value}`;
      if (!sourceEntities.has(entityKey)) {
        sourceEntities.set(entityKey, { entity, flows: [] });
      }
      sourceEntities.get(entityKey)!.flows.push(flow);
    }

    // Create a rule per source entity
    for (const [, { entity, flows: entityFlows }] of sourceEntities) {
      const totalFlowCount = entityFlows.reduce((sum, f) => sum + f.count, 0);

      // Check both endpoints in inventory
      const bothInInventory = entity.inInventory;

      const confidence = calculateConfidence(totalFlowCount, isKnownPort, bothInInventory);

      // Dedup: an ALLOW rule of the host's current ruleset already allows this traffic.
      const interfaces = [...new Set(entityFlows.map((f) => String((direction === 'IN' ? f.inInterface : f.outInterface) ?? '')))];
      if (coveredByDeployedRule(deployedRules, { direction, protocol, port, sourceType: entity.type, sourceValue: entity.value, interfaces })) continue;

      const serviceName = port !== null && KNOWN_SERVICE_PORTS[port] ? ` (${KNOWN_SERVICE_PORTS[port]})` : '';
      const candidate: RecommendedRule = {
        direction: direction as 'IN' | 'OUT',
        action: 'ALLOW',
        protocol,
        ports: port !== null ? String(port) : null,
        sourceType: entity.type,
        sourceValue: entity.value,
        comment: safeComment(
          `Auto-recommended: ${entity.label} → ${protocol}/${port ?? 'any'}${serviceName} (${totalFlowCount} flows observed)` +
            (entity.context ? ` [${entity.context}]` : '')
        ),
        confidence,
        flowCount: totalFlowCount,
        ...(entity.context ? { context: entity.context } : {}),
      };
      if (recommendedRuleProblems(candidate).length > 0) continue;
      recommendedRules.push(candidate);
    }
  }

  // Sort by confidence desc
  recommendedRules.sort((a, b) => b.confidence - a.confidence);

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // Serialize generation per host so concurrent requests cannot create duplicates.
    const hostLock = await client.query(`SELECT id FROM hosts WHERE id = $1 FOR UPDATE`, [hostId]);
    if (!hostLock.rows[0]) throw new RecommendationError('host_not_found', 'Host not found', 404);

    const { rows: pending } = await client.query(
      `SELECT recommended_rules FROM policy_recommendations WHERE host_id = $1 AND status = 'PENDING'`,
      [hostId]
    );
    const pendingKeys = new Set<string>();
    for (const p of pending) {
      const list = (typeof p.recommended_rules === 'string' ? JSON.parse(p.recommended_rules) : p.recommended_rules) ?? [];
      for (const r of list as RecommendedRule[]) pendingKeys.add(ruleKey(r));
    }
    const freshRules = recommendedRules.filter((r) => !pendingKeys.has(ruleKey(r)));
    const skippedDuplicates = recommendedRules.length - freshRules.length;

    if (freshRules.length === 0) {
      await client.query('ROLLBACK');
      return { recommendationId: null, ruleCount: 0, avgConfidence: 0, skippedDuplicates, warnings };
    }

    const avgConfidence = freshRules.reduce((sum, r) => sum + r.confidence, 0) / freshRules.length;

    const { rows } = await client.query(
      `INSERT INTO policy_recommendations (audit_session_id, host_id, status, recommended_rules, confidence_score)
       VALUES ($1, $2, 'PENDING', $3, $4) RETURNING id`,
      [auditSessionId, hostId, JSON.stringify(freshRules), avgConfidence]
    );
    const recommendationId = rows[0].id;

    await client.query(
      `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
       VALUES ($1, 'RECOMMENDATION_GENERATE', 'policy_recommendation', $2, $3)`,
      [actorUserId, recommendationId, JSON.stringify({
        auditSessionId, hostId, ruleCount: freshRules.length, skippedDuplicates,
        ...(session.log_data.flowsTruncated ? { flowsTruncated: true } : {}),
        ...(skippedNoPort > 0 ? { skippedNoPort } : {}),
      })]
    );

    await client.query('COMMIT');
    return {
      recommendationId,
      ruleCount: freshRules.length,
      avgConfidence: Math.round(avgConfidence * 100) / 100,
      skippedDuplicates,
      warnings,
    };
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

export type RecommendationTargetCandidate = { id: string; name: string; scopeType: string; hostCount: number };

/**
 * Decide where a recommendation goes when the caller named no policy set. Its rules were observed on ONE host (and
 * that host's log is all the evidence there is), so they are never added on their own to a policy set that also
 * applies to other hosts:
 *  - a HOST_LIST set whose only member is the host: use it (oldest first, the order of `candidates`)
 *  - no policy set covers the host: create a dedicated HOST_LIST set (`create`)
 *  - otherwise the host is only covered by sets shared with other hosts: the caller must choose (`required`).
 *    A dedicated set is not created silently in that case, because deploying it would replace the rules the host
 *    gets from the shared set.
 */
export function chooseRecommendationTarget(
  candidates: RecommendationTargetCandidate[]
): { use: string } | { create: true } | { required: RecommendationTargetCandidate[] } {
  const dedicated = candidates.find((c) => c.scopeType === 'HOST_LIST' && c.hostCount === 1);
  if (dedicated) return { use: dedicated.id };
  if (candidates.length === 0) return { create: true };
  return { required: candidates };
}

const POLICY_SET_COVERAGE_SQL = `
  SELECT ps.id, ps.name, ps.scope_type,
         CASE ps.scope_type
           WHEN 'HOST_LIST' THEN (SELECT COUNT(*) FROM policy_set_hosts x WHERE x.policy_set_id = ps.id)
           WHEN 'TAG' THEN (SELECT COUNT(*) FROM host_tags ht WHERE ht.tag_id = ps.scope_tag_id)
           WHEN 'VLAN' THEN (SELECT COUNT(*) FROM hosts h WHERE h.vlan_id = ps.scope_vlan_id)
           ELSE 0
         END::int AS host_count,
         CASE ps.scope_type
           WHEN 'HOST_LIST' THEN EXISTS (SELECT 1 FROM policy_set_hosts x WHERE x.policy_set_id = ps.id AND x.host_id = $1)
           WHEN 'TAG' THEN EXISTS (SELECT 1 FROM host_tags ht WHERE ht.tag_id = ps.scope_tag_id AND ht.host_id = $1)
           WHEN 'VLAN' THEN EXISTS (SELECT 1 FROM hosts h WHERE h.vlan_id = ps.scope_vlan_id AND h.id = $1)
           ELSE false
         END AS covers_host
    FROM policy_sets ps`;

/** Policy sets whose scope contains the host (HOST_LIST, TAG, VLAN), with how many hosts each applies to; oldest first. */
async function policySetsCoveringHost(client: import('pg').PoolClient, hostId: string): Promise<RecommendationTargetCandidate[]> {
  const { rows } = await client.query(
    `SELECT c.* FROM (${POLICY_SET_COVERAGE_SQL}) c JOIN policy_sets o ON o.id = c.id WHERE c.covers_host ORDER BY o.created_at ASC, c.id ASC`,
    [hostId]
  );
  return rows.map((r: any) => ({ id: r.id, name: r.name, scopeType: r.scope_type, hostCount: Number(r.host_count) }));
}

/**
 * Apply an ACCEPTED recommendation: create a new DRAFT version of the target policy set that
 * keeps all rules of the base version (latest APPROVED/DEPLOYED, else latest) and appends the
 * recommended rules (skipping ones already present). The draft must go through review.
 */
export async function applyRecommendation(
  recommendationId: string,
  userId: string | null,
  policySetId?: string
): Promise<{
  versionId: string;
  policySetId: string;
  rulesCreated: number;
  rulesCarriedOver: number;
  skippedExisting: number;
  skippedInvalid: Array<{ index: number; problems: string[] }>;
}> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const { rows } = await client.query(
      `SELECT * FROM policy_recommendations WHERE id = $1 FOR UPDATE`,
      [recommendationId]
    );
    if (!rows[0]) throw new RecommendationError('not_found', 'Recommendation not found', 404);
    const rec = rows[0];
    if (rec.status !== 'ACCEPTED') {
      throw new RecommendationError('not_accepted', 'Recommendation must be accepted before applying', 409);
    }

    const storedRules: RecommendedRule[] =
      (typeof rec.recommended_rules === 'string' ? JSON.parse(rec.recommended_rules) : rec.recommended_rules) ?? [];
    // Recommendations stored by older versions may contain rules the API would refuse (IGMP, ports on
    // icmp, ...). Those are never applied; they are reported back instead.
    const skippedInvalid: Array<{ index: number; problems: string[] }> = [];
    const rules = storedRules.filter((r, index) => {
      const problems = recommendedRuleProblems(r);
      if (problems.length) skippedInvalid.push({ index, problems });
      return problems.length === 0;
    });
    if (rules.length === 0) {
      throw new RecommendationError(
        'invalid_recommendation',
        storedRules.length === 0
          ? 'Recommendation contains no rules'
          : `None of the recommended rules is valid: ${skippedInvalid.map((s) => `rule ${s.index + 1}: ${s.problems.join(', ')}`).join('; ')}`
      );
    }

    const { rows: hostInfo } = await client.query(`SELECT hostname, host(mgmt_ip) AS mgmt_ip FROM hosts WHERE id = $1`, [rec.host_id]);
    const hostname = hostInfo[0]?.hostname ?? 'Unknown';
    const observedOn = `host ${hostname}${hostInfo[0]?.mgmt_ip ? ` (${hostInfo[0].mgmt_ip})` : ''}`;

    let targetPolicySetId = policySetId ?? null;
    if (!targetPolicySetId) {
      const choice = chooseRecommendationTarget(await policySetsCoveringHost(client, rec.host_id));
      if ('required' in choice) {
        const list = choice.required.map((c) => `"${c.name}" (${c.scopeType}, ${c.hostCount} host${c.hostCount === 1 ? '' : 's'}, id ${c.id})`).join('; ');
        throw new RecommendationError(
          'policy_set_required',
          `These rules were observed on ${observedOn} only, and every policy set that covers it also applies to other hosts: ${list}. ` +
            'Send policySetId to choose the policy set the rules go into (they will then apply to all of its hosts).',
          409,
          { hostId: rec.host_id, candidates: choice.required }
        );
      }
      if ('use' in choice) targetPolicySetId = choice.use;
    }

    if (!targetPolicySetId) {
      // Create a new HOST_LIST policy set dedicated to this host
      const { rows: ps } = await client.query(
        `INSERT INTO policy_sets (name, description, scope_type, created_by)
         VALUES ($1, $2, 'HOST_LIST', $3) RETURNING id`,
        [await availablePolicySetName(client, `Recommended: ${hostname}`), `Auto-generated from audit recommendation`, userId]
      );
      targetPolicySetId = ps[0].id as string;
      await client.query(
        `INSERT INTO policy_set_hosts (policy_set_id, host_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
        [targetPolicySetId, rec.host_id]
      );
    }

    const locked = await lockPolicySetAndGetBase(client, targetPolicySetId);
    if (!locked) throw new RecommendationError('policy_set_not_found', 'Policy set not found', 404);
    const { base, nextVersionNumber } = locked;
    const existingRules = base ? await loadVersionRules(client, base.id) : [];

    const existingKeys = new Set(
      existingRules
        .filter((r) => r.action === 'ALLOW')
        .map((r) =>
          ruleKey({ direction: r.direction ?? 'IN', protocol: r.protocol, ports: r.ports, sourceType: r.source_type, sourceValue: r.source_value })
        )
    );
    const toAppend = rules.filter((r) => !existingKeys.has(ruleKey(r)));

    // The rules come from one host's log; say so, and how far they reach in this policy set.
    const { rows: coverage } = await client.query(`SELECT c.* FROM (${POLICY_SET_COVERAGE_SQL}) c WHERE c.id = $2`, [rec.host_id, targetPolicySetId]);
    const setHostCount = Number(coverage[0]?.host_count ?? 0);
    const coversHost = coverage[0]?.covers_host === true;
    const reach = !coversHost
      ? `this policy set does not cover that host and applies to ${setHostCount} other host(s)`
      : setHostCount > 1
        ? `this policy set applies to ${setHostCount} hosts, so the rule(s) will apply to all of them`
        : 'this policy set applies to that host only';

    // carriesBaseRules: when the base was never approved, its authors become editors of this version too.
    const versionId = await createDraftVersion(client, {
      policySetId: targetPolicySetId,
      versionNumber: nextVersionNumber,
      base,
      changeSummary: `Audit recommendation: ${toAppend.length} rule(s) observed on ${observedOn} appended to v${base?.version_number ?? 0}; ${reach} — review rule order before submitting`,
      createdBy: userId,
      carriesBaseRules: true,
    });
    await recordPolicyVersionEditor(client, versionId, userId);

    let orderIndex = 0;
    for (const r of existingRules) {
      await insertRule(client, versionId, orderIndex++, r);
    }
    for (const rule of toAppend) {
      await insertRule(client, versionId, orderIndex++, {
        direction: rule.direction,
        action: rule.action,
        protocol: rule.protocol,
        ports: rule.ports,
        source_type: rule.sourceType,
        source_value: rule.sourceValue,
        log_mode: 'NONE',
        comment: rule.comment,
      });
    }

    await client.query(
      `UPDATE policy_recommendations SET status = 'APPLIED', applied_policy_version_id = $2 WHERE id = $1`,
      [recommendationId, versionId]
    );

    await client.query(
      `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
       VALUES ($1, 'RECOMMENDATION_APPLY', 'policy_recommendation', $2, $3)`,
      [userId, recommendationId, JSON.stringify({
        versionId,
        policySetId: targetPolicySetId,
        observedOnHostId: rec.host_id,
        policySetHostCount: setHostCount,
        baseVersionId: base?.id ?? null,
        baseVersionStatus: base?.status ?? null,
        rulesCreated: toAppend.length,
        rulesCarriedOver: existingRules.length,
        skippedInvalid: skippedInvalid.length,
      })]
    );

    await client.query('COMMIT');
    return {
      versionId,
      policySetId: targetPolicySetId,
      rulesCreated: toAppend.length,
      rulesCarriedOver: existingRules.length,
      skippedExisting: rules.length - toAppend.length,
      skippedInvalid,
    };
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}
