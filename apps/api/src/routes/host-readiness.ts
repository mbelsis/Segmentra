import { Router } from 'express';
import { checkHostReadiness, type SshHostInfo } from '@segmentra/executor';
import { pool } from '../db/pool.js';
import { requireAuth, requireRole } from '../middleware/auth.js';
import { getSshCredentialForHost, sshAuthFields, type MaterializedSshCredential } from '../services/ssh-credentials.js';
import { auditRequest } from '../services/audit.js';
import { SecretDecryptError } from '../services/crypto.js';

const hostReadinessRouter = Router();
hostReadinessRouter.use(requireAuth, requireRole('operator', 'admin'));

/**
 * Check readiness for a specific host
 * POST /host-readiness/hosts/:hostId/check
 */
hostReadinessRouter.post('/hosts/:hostId/check', async (req, res) => {
  const hostId = req.params.hostId;

  // Get host info
  const hostRes = await pool.query(
    `SELECT h.id, h.hostname, h.mgmt_ip, h.ssh_port, h.firewall_backend
     FROM hosts h
     WHERE h.id=$1 AND h.enabled=true`,
    [hostId]
  );

  if (!hostRes.rows[0]) {
    return res.status(404).json({ error: 'host_not_found' });
  }

  const host = hostRes.rows[0];

  if (!host.mgmt_ip) {
    return res.status(400).json({ error: 'missing_mgmt_ip', message: 'Host has no management IP' });
  }

  let cred: MaterializedSshCredential;
  try {
    cred = await getSshCredentialForHost(hostId);
  } catch (e: any) {
    if (e?.message === 'missing_ssh_credential') return res.status(400).json({ error: 'missing_ssh_credential' });
    if (e instanceof SecretDecryptError) return res.status(500).json({ error: e.code, message: e.message });
    throw e;
  }

  try {
    const sshHostInfo: SshHostInfo = {
      hostname: host.hostname,
      ip: String(host.mgmt_ip).split('/')[0],
      port: Number(host.ssh_port) || 22,
      ...sshAuthFields(cred),
      backend: ['iptables', 'nftables', 'firewalld', 'ufw'].includes(host.firewall_backend) ? host.firewall_backend : 'auto'
    };

    const result = await checkHostReadiness(sshHostInfo);

    // Persist the auto-detected backend only for a host that is ready and still set to 'auto' (re-checked in
    // the UPDATE: an operator may have chosen a backend while the SSH check was running).
    if (result.ready && result.backend !== 'unknown' && host.firewall_backend === 'auto') {
      const { rowCount } = await pool.query(
        `UPDATE hosts SET firewall_backend=$1, updated_at=now() WHERE id=$2 AND firewall_backend='auto'`,
        [result.backend, hostId]
      );
      if (rowCount) {
        await auditRequest(req, {
          action: 'HOST_BACKEND_AUTO_DETECTED',
          entityType: 'host',
          entityId: hostId,
          metadata: { hostname: host.hostname, previous: 'auto', current: result.backend, source: 'readiness_check' }
        }).catch((e) => {
          // eslint-disable-next-line no-console
          console.error('[Readiness] Failed to write audit event:', e);
        });
      }
    }

    return res.json(result);
  } catch (error: any) {
    return res.status(502).json({ error: 'check_failed', message: error.message });
  } finally {
    cred.cleanup();
  }
});

export default hostReadinessRouter;
