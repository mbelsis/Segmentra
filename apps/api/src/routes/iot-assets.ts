import { Router } from 'express';
import { z } from 'zod';
import { updateSchema } from '../lib/zod-update.js';

import { pool } from '../db/pool.js';
import { requireAuth, requireRole } from '../middleware/auth.js';
import { countRuleReferences } from '../lib/rule-references.js';
import { approvedRuleReferences, mergeReferences, policySetList, type ApprovedReferences } from '../lib/approved-references.js';
import { normalizeMac } from '../services/iot-discovery.js';
import { IOT_ADDRESS_TOO_BROAD_MESSAGE, isIotAddressTooBroad, isStrictIpOrCidr, normalizeIotAddress } from '../services/ip-utils.js';
import { auditIpFromRequest } from '../services/audit.js';

type Db = { query: (sql: string, params?: any[]) => Promise<{ rows: any[]; rowCount?: number | null }> };

async function auditIot(db: Db, req: any, action: string, entityId: string, metadata: Record<string, any>) {
  await db.query(
    `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, ip_address, metadata)
     VALUES ((SELECT id FROM users WHERE username=$1 LIMIT 1), $2, 'iot_asset', $3, $4, $5)`,
    [req.auth!.username, action, entityId, auditIpFromRequest(req), JSON.stringify(metadata)]
  );
}

/**
 * Gateways must be existing, ENABLED hosts: an asset "protected" by a disabled host is protected by nothing.
 * A new assignment also needs the iot-gateway tag (as discovery does, see loadGateway in iot-extras.ts), so that an
 * ordinary server is not picked by mistake: every assigned asset becomes a default-deny forwarding destination on the
 * host. A host already assigned to this asset (`assetId`) is not checked again, so earlier assignments keep working.
 * Returns the problem message, or null (with the gateways' hostnames for the audit event).
 */
async function gatewayProblem(db: Db, ids: string[], assetId: string | null = null): Promise<{ message: string } | { hostnames: string[] }> {
  const unique = [...new Set(ids)];
  if (unique.length === 0) return { hostnames: [] };
  const { rows } = await db.query(`SELECT id::text AS id, hostname, enabled FROM hosts WHERE id = ANY($1::uuid[])`, [unique]);
  const missing = unique.filter((id) => !rows.some((r: any) => r.id === id));
  if (missing.length) return { message: `Gateway host(s) not found: ${missing.join(', ')}` };
  const disabled = rows.filter((r: any) => !r.enabled).map((r: any) => r.hostname);
  if (disabled.length) return { message: `Gateway host(s) ${disabled.join(', ')} are disabled; enable them first.` };
  const { rows: untagged } = await db.query(
    `SELECT h.hostname FROM hosts h
      WHERE h.id = ANY($1::uuid[])
        AND NOT EXISTS (SELECT 1 FROM host_tags ht JOIN tags t ON t.id = ht.tag_id WHERE ht.host_id = h.id AND t.name = 'iot-gateway')
        AND NOT EXISTS (SELECT 1 FROM iot_asset_gateways g WHERE g.host_id = h.id AND g.asset_id::text = $2)
      ORDER BY h.hostname`,
    [unique, assetId]
  );
  if (untagged.length) {
    return { message: `Host(s) ${untagged.map((r: any) => r.hostname).join(', ')} do not carry the iot-gateway tag. Add the tag in the Inventory first.` };
  }
  return { hostnames: rows.map((r: any) => r.hostname) };
}

export const iotAssetsRouter = Router();
iotAssetsRouter.use(requireAuth);

// List IoT assets with their assigned gateways
iotAssetsRouter.get('/', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const assetType = req.query.assetType ? String(req.query.assetType) : null;
  const zone = req.query.zone ? String(req.query.zone) : null;
  const vlanId = req.query.vlanId ? String(req.query.vlanId) : null;
  const gatewayId = req.query.gatewayId ? String(req.query.gatewayId) : null;

  let query = `SELECT ia.*, v.name as vlan_name, v.vlan_tag,
    (SELECT array_agg(t.name) FROM iot_asset_tags iat JOIN tags t ON t.id = iat.tag_id WHERE iat.asset_id = ia.id) as tag_names,
    (SELECT array_agg(json_build_object('id', h.id, 'hostname', h.hostname, 'mgmt_ip', h.mgmt_ip))
     FROM iot_asset_gateways iag JOIN hosts h ON h.id = iag.host_id WHERE iag.asset_id = ia.id) as gateways
   FROM iot_assets ia
   LEFT JOIN vlans v ON v.id = ia.vlan_id
   WHERE 1=1`;
  const params: any[] = [];
  let idx = 1;

  if (assetType) { query += ` AND ia.asset_type = $${idx++}`; params.push(assetType); }
  if (zone) { query += ` AND ia.zone = $${idx++}`; params.push(zone); }
  if (vlanId) { query += ` AND ia.vlan_id = $${idx++}`; params.push(vlanId); }
  if (gatewayId) {
    query += ` AND EXISTS (SELECT 1 FROM iot_asset_gateways iag WHERE iag.asset_id = ia.id AND iag.host_id = $${idx++})`;
    params.push(gatewayId);
  }
  query += ` ORDER BY ia.name ASC`;

  const { rows } = await pool.query(query, params);
  res.json({ assets: rows });
});

// Get single IoT asset with gateways and flows
iotAssetsRouter.get('/:id', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const { rows } = await pool.query(
    `SELECT ia.*, v.name as vlan_name, v.vlan_tag FROM iot_assets ia
     LEFT JOIN vlans v ON v.id = ia.vlan_id WHERE ia.id = $1`,
    [req.params.id]
  );
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });

  const { rows: gateways } = await pool.query(
    `SELECT h.id, h.hostname, h.mgmt_ip, h.firewall_backend, h.enabled
     FROM hosts h JOIN iot_asset_gateways iag ON iag.host_id = h.id
     WHERE iag.asset_id = $1 ORDER BY h.hostname`,
    [req.params.id]
  );

  const { rows: flows } = await pool.query(
    `SELECT * FROM iot_observed_flows
     WHERE source_ip = $1 OR dest_ip = $1
     ORDER BY last_seen_at DESC LIMIT 100`,
    [rows[0].ip_address]
  );

  const { rows: tags } = await pool.query(
    `SELECT t.* FROM tags t JOIN iot_asset_tags iat ON iat.tag_id = t.id WHERE iat.asset_id = $1`,
    [req.params.id]
  );

  res.json({ asset: rows[0], gateways, observedFlows: flows, tags });
});

/**
 * IoT asset address: an IPv4/IPv6 address or a network CIDR (it becomes a FORWARD destination and a
 * protected destination of its gateways, so it must compile). Empty string = no address, as before.
 * Stored normalized (normalizeIotAddress): a CIDR with host bits set (192.168.10.5/24, as `ip addr`
 * prints it and as legacy rows hold it) means that single device and is stored as 192.168.10.5; only a
 * network address (192.168.10.0/24) is kept as a CIDR. Accepting it (instead of refusing) keeps a PUT that
 * resends a legacy row's address working.
 */
export const iotIpAddress = z
  .string()
  .trim()
  .refine((v) => v === '' || isStrictIpOrCidr(v), { message: 'must be an IP address or CIDR (e.g. 192.168.10.5 or 192.168.10.0/24)' })
  .refine((v) => v === '' || !isIotAddressTooBroad(normalizeIotAddress(v)), { message: IOT_ADDRESS_TOO_BROAD_MESSAGE })
  .transform((v) => (v === '' ? '' : normalizeIotAddress(v)!));

const isAdmin = (req: any) => Boolean(req.auth?.roles?.includes('admin'));

/**
 * Rules of approved / pending versions whose addresses come from this asset's address: the asset itself (IOT_ASSET),
 * FORWARD rules on one of its tags (TAG sets include the IoT assets carrying the tag), and FORWARD rules on its VLAN
 * when that VLAN has no subnet (the VLAN then resolves to its members' addresses).
 */
export async function iotAddressReferences(db: Db, assetId: string): Promise<ApprovedReferences> {
  const { rows: tagRows } = await db.query(`SELECT tag_id::text AS id FROM iot_asset_tags WHERE asset_id = $1`, [assetId]);
  const { rows: vlanRows } = await db.query(
    `SELECT v.id::text AS id FROM iot_assets ia JOIN vlans v ON v.id = ia.vlan_id
      WHERE ia.id = $1 AND (v.subnet IS NULL OR btrim(v.subnet) = '')`,
    [assetId]
  );
  return mergeReferences(
    await approvedRuleReferences(db, 'IOT_ASSET', [assetId]),
    await approvedRuleReferences(db, 'TAG', tagRows.map((r: any) => r.id), { forwardOnly: true }),
    await approvedRuleReferences(db, 'VLAN', vlanRows.map((r: any) => r.id), { forwardOnly: true })
  );
}

/**
 * FORWARD rules of approved / pending versions on a VLAN WITHOUT a subnet: such a VLAN resolves to the addresses of its
 * members (hosts and IoT assets, services/forward-rules.ts), so putting an asset into it, or taking one out, changes
 * what those rules allow just like changing the asset's address does. VLANs with a subnet resolve to the subnet.
 */
export async function subnetlessVlanReferences(db: Db, vlanIds: Array<string | null | undefined>): Promise<ApprovedReferences> {
  const ids = [...new Set(vlanIds.filter((x): x is string => !!x).map((x) => String(x).toLowerCase()))];
  if (ids.length === 0) return { rules: 0, policySets: [] };
  const { rows } = await db.query(
    `SELECT id::text AS id FROM vlans WHERE id = ANY($1::uuid[]) AND (subnet IS NULL OR btrim(subnet) = '')`,
    [ids]
  );
  return approvedRuleReferences(db, 'VLAN', rows.map((r: any) => r.id), { forwardOnly: true });
}

const iotVlanForbiddenBody = (refs: ApprovedReferences) => ({
  error: 'iot_vlan_in_approved_policy',
  message: `${refs.rules} FORWARD rule(s) of approved or pending policy versions (policy set(s) ${policySetList(refs.policySets)}) apply to the members of this VLAN (it has no subnet). Only admins can add an IoT asset to it or take one out.`,
  policySets: refs.policySets
});

/**
 * Gateways of the asset that enforce its protection right now: enabled hosts with a successful deployment whose rules
 * are still on the host. Taking the asset away from them (removing the gateway, disabling or deleting the asset) drops
 * the device's default deny at the gateway's next deployment, without any approval. Admin-only.
 */
async function enforcingGateways(db: Db, assetId: string, hostId?: string): Promise<string[]> {
  const { rows } = await db.query(
    `SELECT h.hostname
       FROM iot_asset_gateways iag
       JOIN iot_assets ia ON ia.id = iag.asset_id
       JOIN hosts h ON h.id = iag.host_id
      WHERE iag.asset_id = $1 AND ($2::uuid IS NULL OR iag.host_id = $2::uuid)
        AND ia.enabled = true AND ia.ip_address IS NOT NULL AND btrim(ia.ip_address) <> ''
        AND EXISTS (SELECT 1 FROM deployment_hosts dh
                     WHERE dh.host_id = h.id AND dh.status = 'SUCCEEDED' AND dh.expiry_status IS DISTINCT FROM 'REMOVED')
      ORDER BY h.hostname`,
    [assetId, hostId ?? null]
  );
  return rows.map((r: any) => String(r.hostname));
}

const iotProtectionForbiddenBody = (hostnames: string[]) => ({
  error: 'iot_protection_in_effect',
  message: `Gateway(s) ${hostnames.join(', ')} enforce the default deny for this device. Removing it from them (or disabling / deleting the asset) drops that protection at their next deployment. Only admins can do that.`,
  gateways: hostnames
});

const isUuid = (v: unknown) => z.string().guid().safeParse(v).success;

/** MAC address: stored as lowercase colon form (aa:bb:cc:dd:ee:ff) whatever separator was typed; '' = none. */
export const iotMacAddress = z
  .string()
  .trim()
  .refine((v) => v === '' || normalizeMac(v) !== null, { message: 'must be a MAC address (e.g. aa:bb:cc:dd:ee:ff)' })
  .transform((v) => (v === '' ? '' : normalizeMac(v)!));

const iotAssetSchema = z.object({
  name: z.string().min(1),
  description: z.string().optional(),
  assetType: z.enum(['plc', 'hmi', 'sensor', 'camera', 'printer', 'hvac', 'medical', 'other']).default('sensor'),
  vendor: z.string().optional(),
  model: z.string().optional(),
  firmwareVersion: z.string().optional(),
  macAddress: iotMacAddress.optional(),
  ipAddress: iotIpAddress.optional(),
  vlanId: z.string().guid().optional().nullable(),
  zone: z.string().optional(),
  criticality: z.enum(['critical', 'high', 'medium', 'low']).default('medium'),
  fingerprint: z.record(z.string(), z.any()).optional(),
  discoveredBy: z.string().optional(),
  enabled: z.boolean().default(true),
  gatewayIds: z.array(z.string().guid()).optional(),
});

// Create IoT asset
iotAssetsRouter.post('/', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = iotAssetSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;
  if (b.gatewayIds?.length) {
    const gw = await gatewayProblem(pool, b.gatewayIds);
    if ('message' in gw) return res.status(400).json({ error: 'invalid_gateway', message: gw.message });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    // A new member of a subnet-less VLAN that approved FORWARD rules use widens those rules. Admin-only.
    if (b.vlanId && !isAdmin(req)) {
      const refs = await subnetlessVlanReferences(client, [b.vlanId]);
      if (refs.rules > 0) {
        await client.query('ROLLBACK');
        return res.status(403).json(iotVlanForbiddenBody(refs));
      }
    }

    const { rows } = await client.query(
      `INSERT INTO iot_assets (name, description, asset_type, vendor, model, firmware_version, mac_address, ip_address, vlan_id, zone, criticality, fingerprint, discovered_by, enabled)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) RETURNING *`,
      [b.name, b.description ?? null, b.assetType, b.vendor ?? null, b.model ?? null,
       b.firmwareVersion ?? null, b.macAddress ?? null, b.ipAddress ?? null, b.vlanId ?? null,
       b.zone ?? null, b.criticality, JSON.stringify(b.fingerprint ?? {}),
       b.discoveredBy ?? null, b.enabled]
    );

    // Assign gateways if provided
    if (b.gatewayIds?.length) {
      for (const gid of b.gatewayIds) {
        await client.query(
          `INSERT INTO iot_asset_gateways (asset_id, host_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
          [rows[0].id, gid]
        );
      }
    }

    const userRes = await client.query(`SELECT id FROM users WHERE username=$1 LIMIT 1`, [req.auth!.username]);
    const userId = userRes.rows[0]?.id ?? null;
    await client.query(
      `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
       VALUES ($1, 'IOT_ASSET_CREATE', 'iot_asset', $2, $3)`,
      [userId, rows[0].id, JSON.stringify({ name: b.name, assetType: b.assetType, gatewayCount: b.gatewayIds?.length ?? 0 })]
    );

    await client.query('COMMIT');
    res.status(201).json({ asset: rows[0] });
  } catch (e: any) {
    await client.query('ROLLBACK').catch(() => {});
    throw e; // global handler maps FK/validation errors (e.g. unknown gateway host -> 409)
  } finally {
    client.release();
  }
});

// Update IoT asset
iotAssetsRouter.put('/:id', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = updateSchema(iotAssetSchema).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;

  if (!isUuid(req.params.id)) return res.status(404).json({ error: 'not_found' });

  const client = await pool.connect();
  let rows: any[];
  try {
    await client.query('BEGIN');
    // Checks and write in one transaction, on the locked row: two requests cannot each pass a check the other
    // invalidates. A missing asset is answered by the UPDATE (404).
    const { rows: cur } = await client.query(`SELECT ip_address, vlan_id::text AS vlan_id, enabled FROM iot_assets WHERE id = $1 FOR UPDATE`, [req.params.id]);
    if (cur[0] && !isAdmin(req)) {
      // The address of an asset that approved / pending rules resolve (directly, through its tags or its subnet-less
      // VLAN) decides what those rules allow: changing it widens what the approver reviewed. So does switching the
      // asset on or off (only enabled assets are resolved). Admin-only.
      // COALESCE below: '' is stored as '' (no address); compare normalized forms so a resent legacy value is no change.
      const before = cur[0].ip_address ? (normalizeIotAddress(cur[0].ip_address) ?? String(cur[0].ip_address).trim()) : '';
      const addressChanged = b.ipAddress !== undefined && b.ipAddress !== before;
      const enabledChanged = b.enabled !== undefined && b.enabled !== Boolean(cur[0].enabled);
      if (addressChanged || enabledChanged) {
        const refs = await iotAddressReferences(client, req.params.id);
        if (refs.rules > 0) {
          await client.query('ROLLBACK');
          return res.status(403).json({
            error: 'iot_address_in_approved_policy',
            message: `${refs.rules} rule(s) of approved or pending policy versions (policy set(s) ${policySetList(refs.policySets)}) apply to this IoT asset's address. Only admins can change it${enabledChanged && !addressChanged ? ' or enable / disable the asset' : ''}.`,
            policySets: refs.policySets
          });
        }
      }
      // Moving the asset into or out of a subnet-less VLAN that approved FORWARD rules use changes those rules.
      const newVlan = b.vlanId ? String(b.vlanId).toLowerCase() : null;
      if (b.vlanId !== undefined && newVlan !== (cur[0].vlan_id ?? null)) {
        const refs = await subnetlessVlanReferences(client, [newVlan, cur[0].vlan_id]);
        if (refs.rules > 0) {
          await client.query('ROLLBACK');
          return res.status(403).json(iotVlanForbiddenBody(refs));
        }
      }
      // Disabling the asset drops its default deny on the gateways that enforce it. So does clearing or changing
      // its address: the default deny is built for the stored address, so the real device (still at the old
      // address) loses it at the gateways' next deployment.
      if ((b.enabled === false && cur[0].enabled) || addressChanged) {
        const gateways = await enforcingGateways(client, req.params.id);
        if (gateways.length) {
          await client.query('ROLLBACK');
          const body = iotProtectionForbiddenBody(gateways);
          return res.status(403).json(addressChanged && !(b.enabled === false && cur[0].enabled)
            ? {
                ...body,
                message: `Gateway(s) ${gateways.join(', ')} enforce the default deny for this device at its current address. Changing or clearing the address drops that protection for the device at their next deployment. Only admins can do that.`
              }
            : body);
        }
      }
    }

    // gatewayIds replaces the assignments (omitted = unchanged).
    if (cur[0] && b.gatewayIds !== undefined) {
      const wanted = [...new Set(b.gatewayIds.map((g) => g.toLowerCase()))];
      const { rows: assigned } = await client.query(`SELECT host_id::text AS id FROM iot_asset_gateways WHERE asset_id = $1`, [req.params.id]);
      const before = assigned.map((r: any) => String(r.id));
      const added = wanted.filter((g) => !before.includes(g));
      const removed = before.filter((g: string) => !wanted.includes(g));
      const gw = await gatewayProblem(client, added, req.params.id);
      if ('message' in gw) {
        await client.query('ROLLBACK');
        return res.status(400).json({ error: 'invalid_gateway', message: gw.message });
      }
      if (!isAdmin(req)) {
        const enforcing: string[] = [];
        for (const g of removed) enforcing.push(...(await enforcingGateways(client, req.params.id, g)));
        if (enforcing.length) {
          await client.query('ROLLBACK');
          return res.status(403).json(iotProtectionForbiddenBody(enforcing));
        }
      }
      for (const g of added) {
        await client.query(`INSERT INTO iot_asset_gateways (asset_id, host_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, [req.params.id, g]);
      }
      if (removed.length) {
        await client.query(`DELETE FROM iot_asset_gateways WHERE asset_id = $1 AND host_id = ANY($2::uuid[])`, [req.params.id, removed]);
      }
      if (added.length) await auditIot(client, req, 'IOT_GATEWAY_ASSIGN', req.params.id, { gatewayIds: added, gatewayHostnames: gw.hostnames });
      for (const g of removed) await auditIot(client, req, 'IOT_GATEWAY_REMOVE', req.params.id, { gatewayId: g });
    }

    ({ rows } = await client.query(
      `UPDATE iot_assets
       SET name = COALESCE($2, name), description = COALESCE($3, description),
           asset_type = COALESCE($4, asset_type), vendor = COALESCE($5, vendor),
           model = COALESCE($6, model), firmware_version = COALESCE($7, firmware_version),
           mac_address = COALESCE($8, mac_address), ip_address = COALESCE($9, ip_address),
           vlan_id = CASE WHEN $15::boolean THEN $10::uuid ELSE vlan_id END, zone = COALESCE($11, zone),
           criticality = COALESCE($12, criticality),
           fingerprint = COALESCE($13, fingerprint), enabled = COALESCE($14, enabled),
           updated_at = now()
       WHERE id = $1 RETURNING *`,
      [req.params.id, b.name ?? null, b.description ?? null, b.assetType ?? null,
       b.vendor ?? null, b.model ?? null, b.firmwareVersion ?? null, b.macAddress ?? null,
       b.ipAddress ?? null, b.vlanId ?? null, b.zone ?? null, b.criticality ?? null,
       b.fingerprint ? JSON.stringify(b.fingerprint) : null, b.enabled ?? null, b.vlanId !== undefined]
    ));
    await client.query('COMMIT');
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });

  await pool.query(
    `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
     VALUES ((SELECT id FROM users WHERE username=$1 LIMIT 1), 'IOT_ASSET_UPDATE', 'iot_asset', $2, $3)`,
    [req.auth!.username, req.params.id, JSON.stringify({ name: rows[0].name, changes: b })]
  );

  res.json({ asset: rows[0] });
});

// Delete IoT asset
iotAssetsRouter.delete('/:id', requireRole('operator', 'admin'), async (req, res) => {
  // Rules store the asset id without a foreign key: deleting it would silently empty their destination set.
  if (!isUuid(req.params.id)) return res.status(404).json({ error: 'not_found' });
  const refs = await countRuleReferences('IOT_ASSET', req.params.id);
  if (refs.total > 0) {
    return res.status(409).json({
      error: 'iot_asset_in_use',
      message: `IoT asset is used as a source or destination by ${refs.policyRules} policy rule(s) and ${refs.templateRules} template rule(s). Change those rules first.`,
      usage: refs
    });
  }
  if (!isAdmin(req)) {
    // Through its tags or its subnet-less VLAN the asset's address is part of what approved FORWARD rules allow, and
    // its gateways enforce a default deny for it: deleting it changes both without an approval.
    const approved = await iotAddressReferences(pool, req.params.id);
    if (approved.rules > 0) {
      return res.status(403).json({
        error: 'iot_address_in_approved_policy',
        message: `${approved.rules} rule(s) of approved or pending policy versions (policy set(s) ${policySetList(approved.policySets)}) apply to this IoT asset's address. Only admins can delete it.`,
        policySets: approved.policySets
      });
    }
    const gateways = await enforcingGateways(pool, req.params.id);
    if (gateways.length) return res.status(403).json(iotProtectionForbiddenBody(gateways));
  }
  const { rowCount } = await pool.query(`DELETE FROM iot_assets WHERE id = $1`, [req.params.id]);
  if (!rowCount) return res.status(404).json({ error: 'not_found' });

  await pool.query(
    `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
     VALUES ((SELECT id FROM users WHERE username=$1 LIMIT 1), 'IOT_ASSET_DELETE', 'iot_asset', $2, $3)`,
    [req.auth!.username, req.params.id, JSON.stringify({ assetId: req.params.id })]
  );

  res.json({ ok: true });
});

// Bulk import IoT assets
iotAssetsRouter.post('/bulk-import', requireRole('operator', 'admin'), async (req, res) => {
  const bodySchema = z.object({ assets: z.array(iotAssetSchema) });
  const parsed = bodySchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body' });

  // Same rule as a single create: a non-admin cannot add members to a subnet-less VLAN that approved FORWARD rules use.
  const guardedVlans = new Map<string, string>();
  if (!isAdmin(req)) {
    for (const vlanId of new Set(parsed.data.assets.map((a) => a.vlanId).filter((x): x is string => !!x).map((x) => x.toLowerCase()))) {
      const refs = await subnetlessVlanReferences(pool, [vlanId]);
      if (refs.rules > 0) guardedVlans.set(vlanId, iotVlanForbiddenBody(refs).message);
    }
  }

  let imported = 0;
  const failures: Array<{ index: number; name: string; error: string }> = [];
  for (const [index, asset] of parsed.data.assets.entries()) {
    const refused = asset.vlanId ? guardedVlans.get(asset.vlanId.toLowerCase()) : undefined;
    if (refused) {
      failures.push({ index, name: asset.name, error: refused });
      continue;
    }
    try {
      await pool.query(
        `INSERT INTO iot_assets (name, asset_type, vendor, model, mac_address, ip_address, vlan_id, zone, criticality, fingerprint, enabled)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
        [asset.name, asset.assetType, asset.vendor ?? null, asset.model ?? null,
         asset.macAddress ?? null, asset.ipAddress ?? null, asset.vlanId ?? null,
         asset.zone ?? null, asset.criticality, JSON.stringify(asset.fingerprint ?? {}), asset.enabled]
      );
      imported++;
    } catch (e: any) {
      failures.push({ index, name: asset.name, error: e?.detail || e?.message || String(e) });
    }
  }

  await pool.query(
    `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
     VALUES ((SELECT id FROM users WHERE username=$1 LIMIT 1), 'IOT_ASSET_BULK_IMPORT', 'iot_asset', uuid_generate_v4(), $2)`,
    [req.auth!.username, JSON.stringify({ imported, failed: failures.length, total: parsed.data.assets.length })]
  );

  res.json({ imported, failed: failures.length, total: parsed.data.assets.length, failures });
});

// === Gateway Assignment ===

// Assign gateway(s) to an IoT asset
iotAssetsRouter.post('/:id/gateways', requireRole('operator', 'admin'), async (req, res) => {
  const bodySchema = z.object({ gatewayIds: z.array(z.string().guid()).min(1) });
  const parsed = bodySchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body' });
  const gw = await gatewayProblem(pool, parsed.data.gatewayIds, req.params.id);
  if ('message' in gw) return res.status(400).json({ error: 'invalid_gateway', message: gw.message });

  const added: string[] = [];
  for (const gid of parsed.data.gatewayIds) {
    const r = await pool.query(
      `INSERT INTO iot_asset_gateways (asset_id, host_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
      [req.params.id, gid]
    );
    if (r.rowCount) added.push(gid);
  }
  if (added.length) await auditIot(pool, req, 'IOT_GATEWAY_ASSIGN', req.params.id, { gatewayIds: added, gatewayHostnames: gw.hostnames });
  res.json({ ok: true, assigned: parsed.data.gatewayIds.length });
});

// Remove gateway from IoT asset
iotAssetsRouter.delete('/:id/gateways/:hostId', requireRole('operator', 'admin'), async (req, res) => {
  if (!isUuid(req.params.id) || !isUuid(req.params.hostId)) return res.status(404).json({ error: 'not_found' });
  if (!isAdmin(req)) {
    const gateways = await enforcingGateways(pool, req.params.id, req.params.hostId);
    if (gateways.length) return res.status(403).json(iotProtectionForbiddenBody(gateways));
  }
  const r = await pool.query(
    `DELETE FROM iot_asset_gateways WHERE asset_id = $1 AND host_id = $2`,
    [req.params.id, req.params.hostId]
  );
  // Removing the gateway drops the device's default-deny at the gateway's next deployment.
  if (r.rowCount) await auditIot(pool, req, 'IOT_GATEWAY_REMOVE', req.params.id, { gatewayId: req.params.hostId });
  res.json({ ok: true });
});

// === Gateway View ===

// List IoT gateways (hosts tagged "iot-gateway") with protected asset counts and deployed policy info
iotAssetsRouter.get('/gateways/list', requireRole('viewer', 'operator', 'approver', 'admin'), async (_req, res) => {
  const { rows } = await pool.query(
    `SELECT h.id, h.hostname, h.mgmt_ip, h.firewall_backend, h.enabled,
       (SELECT COUNT(*)::int FROM iot_asset_gateways iag WHERE iag.host_id = h.id) as protected_asset_count,
       (SELECT COALESCE(json_agg(json_build_object('id', ia.id, 'name', ia.name, 'ip_address', ia.ip_address, 'enabled', ia.enabled) ORDER BY ia.name), '[]'::json)
          FROM iot_assets ia JOIN iot_asset_gateways iag ON iag.asset_id = ia.id
         WHERE iag.host_id = h.id) as protected_assets,
       (SELECT json_build_object(
          'deploymentId', d.id, 'status', d.status, 'policySetName', ps.name,
          'versionNumber', pv.version_number, 'deployedAt', COALESCE(dh.finished_at, d.finished_at),
          'removedByExpiry', dh.expiry_status IS NOT DISTINCT FROM 'REMOVED',
          'forwardRuleCount', (SELECT COUNT(*)::int FROM policy_rules pr WHERE pr.policy_version_id = pv.id AND pr.direction = 'FORWARD')
        )
        FROM deployment_hosts dh
        JOIN deployments d ON d.id = dh.deployment_id
        JOIN policy_versions pv ON pv.id = d.policy_version_id
        JOIN policy_sets ps ON ps.id = pv.policy_set_id
        WHERE dh.host_id = h.id AND dh.status = 'SUCCEEDED'
        ORDER BY COALESCE(dh.finished_at, d.finished_at, d.created_at) DESC LIMIT 1
       ) as last_deployment
     FROM hosts h
     JOIN host_tags ht ON ht.host_id = h.id
     JOIN tags t ON t.id = ht.tag_id
     WHERE t.name = 'iot-gateway'
     ORDER BY h.hostname ASC`
  );
  res.json({ gateways: rows });
});

// Get single gateway with its protected assets and deployment history
iotAssetsRouter.get('/gateways/:hostId', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const { rows: hostRows } = await pool.query(
    `SELECT h.*, v.name as vlan_name, v.vlan_tag
     FROM hosts h LEFT JOIN vlans v ON v.id = h.vlan_id WHERE h.id = $1`,
    [req.params.hostId]
  );
  if (!hostRows[0]) return res.status(404).json({ error: 'not_found' });

  const { rows: assets } = await pool.query(
    `SELECT ia.id, ia.name, ia.asset_type, ia.vendor, ia.model, ia.ip_address, ia.zone, ia.criticality
     FROM iot_assets ia JOIN iot_asset_gateways iag ON iag.asset_id = ia.id
     WHERE iag.host_id = $1 ORDER BY ia.name`,
    [req.params.hostId]
  );

  const { rows: deployments } = await pool.query(
    `SELECT d.id, d.status, d.finished_at, d.created_at, ps.name as policy_set_name, pv.version_number
     FROM deployment_hosts dh
     JOIN deployments d ON d.id = dh.deployment_id
     JOIN policy_versions pv ON pv.id = d.policy_version_id
     JOIN policy_sets ps ON ps.id = pv.policy_set_id
     WHERE dh.host_id = $1 AND dh.status = 'SUCCEEDED'
     ORDER BY d.finished_at DESC LIMIT 10`,
    [req.params.hostId]
  );

  res.json({ gateway: hostRows[0], protectedAssets: assets, recentDeployments: deployments });
});

// === Tags ===

/**
 * A tag that FORWARD rules of approved / pending versions use as source or destination resolves to the hosts AND IoT
 * assets carrying it: adding or removing it on an asset changes what those rules allow. Admin-only. Returns the 403 body.
 */
async function iotTagChangeForbidden(req: any, tagId: string): Promise<{ error: string; message: string; policySets: string[] } | null> {
  if (isAdmin(req)) return null;
  const refs = await approvedRuleReferences(pool, 'TAG', [tagId], { forwardOnly: true });
  if (refs.rules === 0) return null;
  return {
    error: 'iot_tag_in_approved_policy',
    message: `This tag is used by ${refs.rules} FORWARD rule(s) of approved or pending policy versions (policy set(s) ${policySetList(refs.policySets)}), which apply to the IoT assets carrying it. Only admins can add it to or remove it from an IoT asset.`,
    policySets: refs.policySets
  };
}
iotAssetsRouter.post('/:id/tags', requireRole('operator', 'admin'), async (req, res) => {
  const bodySchema = z.object({ tagId: z.string().guid() });
  const parsed = bodySchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body' });
  const blocked = await iotTagChangeForbidden(req, parsed.data.tagId);
  if (blocked) return res.status(403).json(blocked);

  const r = await pool.query(
    `INSERT INTO iot_asset_tags (asset_id, tag_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
    [req.params.id, parsed.data.tagId]
  );
  if (r.rowCount) await auditIot(pool, req, 'IOT_ASSET_TAG_ADD', req.params.id, { tagId: parsed.data.tagId });
  res.json({ ok: true });
});

iotAssetsRouter.delete('/:id/tags/:tagId', requireRole('operator', 'admin'), async (req, res) => {
  const blocked = await iotTagChangeForbidden(req, req.params.tagId);
  if (blocked) return res.status(403).json(blocked);
  const r = await pool.query(
    `DELETE FROM iot_asset_tags WHERE asset_id = $1 AND tag_id = $2`,
    [req.params.id, req.params.tagId]
  );
  if (r.rowCount) await auditIot(pool, req, 'IOT_ASSET_TAG_REMOVE', req.params.id, { tagId: req.params.tagId });
  res.json({ ok: true });
});

// === Flows ===
iotAssetsRouter.get('/:id/flows', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const { rows: asset } = await pool.query(`SELECT ip_address FROM iot_assets WHERE id = $1`, [req.params.id]);
  if (!asset[0]) return res.status(404).json({ error: 'not_found' });

  const { rows } = await pool.query(
    `SELECT * FROM iot_observed_flows WHERE source_ip = $1 OR dest_ip = $1 ORDER BY last_seen_at DESC LIMIT 200`,
    [asset[0].ip_address]
  );
  res.json({ flows: rows });
});

// === Baseline ===
iotAssetsRouter.post('/:id/baseline', requireRole('operator', 'admin'), async (req, res) => {
  const { rows: asset } = await pool.query(`SELECT * FROM iot_assets WHERE id = $1`, [req.params.id]);
  if (!asset[0]) return res.status(404).json({ error: 'not_found' });

  const { rows: flows } = await pool.query(
    `SELECT * FROM iot_observed_flows WHERE source_ip = $1 OR dest_ip = $1`,
    [asset[0].ip_address]
  );

  await pool.query(
    `UPDATE iot_assets SET fingerprint = jsonb_set(COALESCE(fingerprint, '{}'), '{baseline}', $2), updated_at = now() WHERE id = $1`,
    [req.params.id, JSON.stringify({ flows: flows.length, capturedAt: new Date().toISOString(), flowSummary: flows.slice(0, 50) })]
  );

  await pool.query(
    `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
     VALUES ((SELECT id FROM users WHERE username=$1 LIMIT 1), 'IOT_ASSET_BASELINE', 'iot_asset', $2, $3)`,
    [req.auth!.username, req.params.id, JSON.stringify({ assetId: req.params.id, flows: flows.length })]
  );

  res.json({ ok: true, baselineFlows: flows.length });
});
