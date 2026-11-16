import crypto from 'node:crypto';

import express, { Router } from 'express';

import { requireAuth, requireRole } from '../middleware/auth.js';
import { auditIpFromRequest, auditRequest } from '../services/audit.js';
import { BackupImportConflictError, buildBackup, importBackup, parseBackupDocument } from '../services/backup.js';

/**
 * Configuration backup and restore (admin only).
 *   GET  /api/backup/export            -> JSON document (download)
 *   POST /api/backup/import?dryRun=1   -> { dryRun, counts, warnings, problems }
 * See services/backup.ts for what the document contains and how an import behaves.
 */
export const backupRouter = Router();
backupRouter.use(requireAuth, requireRole('admin'));

backupRouter.get('/export', async (req, res) => {
  const { document, warnings } = await buildBackup(req.auth!.username);
  await auditRequest(req, {
    action: 'BACKUP_EXPORT',
    entityType: 'backup',
    entityId: crypto.randomUUID(),
    metadata: { by: req.auth!.username, counts: document.counts, warnings },
  });
  const stamp = (document.exportedAt ?? new Date().toISOString()).replace(/[:.]/g, '-').slice(0, 19);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="segmentra-backup-${stamp}.json"`);
  res.setHeader('X-Segmentra-Backup-Warnings', String(warnings.length));
  res.send(JSON.stringify({ ...document, warnings }, null, 2));
});

/**
 * Body limit for POST /api/backup/import. The global JSON parser (1 MB) skips this path (index.ts); the body
 * is parsed here, after requireAuth + requireRole('admin'). Keep nginx client_max_body_size >= this.
 */
export const BACKUP_IMPORT_BODY_LIMIT = '25mb';

/**
 * The body is the backup document itself (the downloaded file, sent as-is with any content type, e.g.
 * application/json or application/octet-stream) or { "content": "<the file as text>" }.
 */
backupRouter.post('/import', express.raw({ type: () => true, limit: BACKUP_IMPORT_BODY_LIMIT }), async (req, res) => {
  const dryRun = String(req.query.dryRun ?? '') === 'true' || String(req.query.dryRun ?? '') === '1';
  let raw: unknown;
  const text = Buffer.isBuffer(req.body) ? req.body.toString('utf8').replace(/^\uFEFF/, '') : '';
  if (!text.trim()) return res.status(400).json({ error: 'invalid_json', message: 'the request body is empty: send the backup document' });
  try {
    raw = JSON.parse(text);
  } catch (e: any) {
    return res.status(400).json({ error: 'invalid_json', message: e?.message ?? 'not valid JSON' });
  }
  // Accept either the document itself or { content: "<json text>" } (file upload from the UI)
  if (raw && typeof raw === 'object' && 'content' in (raw as any) && typeof (raw as any).content === 'string') {
    try {
      raw = JSON.parse(String((raw as any).content).replace(/^\uFEFF/, ''));
    } catch (e: any) {
      return res.status(400).json({ error: 'invalid_json', message: e?.message ?? 'not valid JSON' });
    }
  }
  if (raw && typeof raw === 'object' && 'warnings' in (raw as any)) delete (raw as any).warnings; // from a downloaded export
  const parsed = parseBackupDocument(raw);
  if (!parsed.document) {
    return res.status(400).json({ error: 'invalid_backup', problems: parsed.problems });
  }
  try {
    const result = await importBackup(parsed.document, {
      dryRun, actorUserId: req.auth!.userId, actorUsername: req.auth!.username, ipAddress: auditIpFromRequest(req),
    });
    return res.json(result);
  } catch (e) {
    if (e instanceof BackupImportConflictError) return res.status(409).json({ error: 'backup_conflict', message: e.message });
    throw e;
  }
});
