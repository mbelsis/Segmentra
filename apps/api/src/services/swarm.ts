import { swarmAllows, swarmOutAllows, type SwarmProfile } from '@segmentra/compiler';

import { pool } from '../db/pool.js';
import { cidrContains, hostIpOnly } from './ip-utils.js';

/**
 * Docker-related compiler input of a host: its Swarm profile (with the addresses of the other nodes
 * of the same swarm) and whether published ports are covered. Spread into compileHostPolicy's input.
 */
export async function getDockerCompileInput(hostId: string): Promise<{ swarm: SwarmProfile | null; dockerPublishedPorts: boolean }> {
  const { rows } = await pool.query(
    `SELECT swarm_cluster, swarm_role, swarm_encrypted_overlay, docker_published_ports FROM hosts WHERE id = $1`,
    [hostId]
  );
  const h = rows[0];
  if (!h) return { swarm: null, dockerPublishedPorts: false };

  let swarm: SwarmProfile | null = null;
  if (h.swarm_cluster) {
    const { rows: peers } = await pool.query(
      `SELECT COALESCE(NULLIF(btrim(swarm_addr), ''), host(mgmt_ip)) AS addr
         FROM hosts
        WHERE swarm_cluster = $1 AND id <> $2 AND enabled = true`,
      [h.swarm_cluster, hostId]
    );
    const peerCidrs = peers.map((p: any) => hostIpOnly(p.addr)).filter((a: string | null): a is string => !!a);
    swarm = {
      role: h.swarm_role === 'manager' ? 'manager' : 'worker',
      peerCidrs: Array.from(new Set(peerCidrs)),
      encryptedOverlay: Boolean(h.swarm_encrypted_overlay),
    };
  }
  return { swarm, dockerPublishedPorts: Boolean(h.docker_published_ports) };
}

/**
 * The compiler's Docker Swarm baseline (packages/compiler swarmAllows / swarmOutAllows) for one packet: 'in' = from
 * `peerIp` to this node, 'out' = from this node to `peerIp`. Returns the baseline label when it accepts the packet
 * (the peer is another node of the swarm and the port is a cluster port), else null.
 */
export function swarmBaselineMatch(
  swarm: SwarmProfile | null | undefined,
  way: 'in' | 'out',
  peerIp: string,
  protocol: string,
  port: number | null
): string | null {
  if (!swarm || !swarm.peerCidrs.some((p) => cidrContains(p, peerIp))) return null;
  const allows = way === 'in' ? swarmAllows(swarm) : swarmOutAllows(swarm);
  return allows.find((a) => a.proto === protocol && (a.port ?? null) === port)?.label ?? null;
}
