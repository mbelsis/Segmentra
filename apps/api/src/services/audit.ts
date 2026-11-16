import net from 'node:net';

import type { Request } from 'express';

import { pool } from '../db/pool.js';

export interface AuditEventParams {
  actorUserId: string | null;
  action: string;
  entityType: string;
  entityId: string;
  ipAddress?: string | null;
  metadata?: Record<string, any>;
}

/** Anything with a pg-style query() (the pool or a PoolClient inside a transaction). */
export type AuditQueryable = { query: (text: string, params?: any[]) => Promise<unknown> };

/**
 * Normalised source IP of a request for audit_events.ip_address (an inet column): req.ip (which honours
 * TRUST_PROXY), with an IPv4-mapped IPv6 address shown as plain IPv4. Returns null when there is no usable
 * address, so a malformed value can never make the audit INSERT fail.
 */
export function auditIpFromRequest(req: Pick<Request, 'ip'> | { ip?: string | null } | null | undefined): string | null {
  let ip = req?.ip ? String(req.ip).trim() : '';
  if (!ip) return null;
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  if (mapped) ip = mapped[1];
  // Strip an IPv6 zone index (fe80::1%eth0): inet does not accept it.
  const zone = ip.indexOf('%');
  if (zone > 0 && net.isIPv6(ip.slice(0, zone))) ip = ip.slice(0, zone);
  return net.isIP(ip) ? ip : null;
}

export async function createAuditEvent(params: AuditEventParams, db: AuditQueryable = pool): Promise<void> {
  const ip = params.ipAddress ? auditIpFromRequest({ ip: params.ipAddress }) : null;
  await db.query(
    `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, ip_address, metadata)
     VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
    [
      params.actorUserId,
      params.action,
      params.entityType,
      params.entityId,
      ip,
      params.metadata || null
    ]
  );

  // SIEM forwarding is not done here: a trigger on audit_events notifies the API and
  // services/siem-audit-listener.ts forwards every committed row (at least once), however it was inserted.
}

/**
 * Record an audit event for an HTTP request: the actor is the authenticated user (req.auth, null when the
 * request is unauthenticated, e.g. a failed login) and the source IP is taken from the request.
 * Pass `db` (a PoolClient) to write inside the caller's transaction.
 */
export async function auditRequest(
  req: Request,
  params: Omit<AuditEventParams, 'actorUserId' | 'ipAddress'> & { actorUserId?: string | null },
  db: AuditQueryable = pool
): Promise<void> {
  const actorUserId = params.actorUserId !== undefined ? params.actorUserId : ((req as any).auth?.userId ?? null);
  await createAuditEvent(
    {
      actorUserId,
      action: params.action,
      entityType: params.entityType,
      entityId: params.entityId,
      ipAddress: auditIpFromRequest(req),
      metadata: params.metadata,
    },
    db
  );
}
