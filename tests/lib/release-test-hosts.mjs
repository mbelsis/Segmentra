// Integration tests that run against the development API leave their hosts behind (deployment history cannot be
// deleted). They reuse fixed addresses (TEST-NET, 127.0.0.1 + an SSH port), and since audit round 7 one SSH target
// (management IP + SSH port) can belong to only one host (409 mgmt_ip_taken), so a second run would be refused.
// Before creating a host, a test calls releaseTestMgmtIp: hosts on the same address and port whose name is
// `<prefix>-<run suffix>` (hosts an earlier run of the same test created) are deleted, or, when they have deployment
// history, disabled and their management IP cleared (the history stays). Any other host on that target is left alone
// and the test fails with a clear message instead.

/** "10.0.0.5/32" and "10.0.0.5" are the same address; hosts.mgmt_ip is inet and may come back with a prefix. */
function bareAddress(value) {
  return String(value ?? '').replace(/\/(32|128)$/, '').toLowerCase();
}

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * @param {object} o
 * @param {string} o.apiBase  e.g. http://localhost:8080/api
 * @param {string} o.token    an admin token (the SSH target is admin-only)
 * @param {string} o.ip       management IP the test is about to use
 * @param {number} [o.sshPort=22]
 * @param {string|string[]} o.prefix  hostname prefix(es) of this test's hosts, without the run suffix
 * @returns {Promise<number>} how many leftover hosts were released
 */
export async function releaseTestMgmtIp({ apiBase, token, ip, sshPort = 22, prefix }) {
  const headers = { authorization: `Bearer ${token}`, 'content-type': 'application/json' };
  const prefixes = (Array.isArray(prefix) ? prefix : [prefix]).map(escapeRegExp);
  const own = new RegExp(`^(${prefixes.join('|')})-[a-z0-9]+$`);
  const res = await fetch(`${apiBase}/hosts?ip=${encodeURIComponent(ip)}&limit=1000`, { headers });
  if (!res.ok) throw new Error(`releaseTestMgmtIp: GET /hosts -> ${res.status}: ${await res.text()}`);
  const { hosts = [] } = await res.json();
  const sameTarget = hosts.filter((h) => bareAddress(h.mgmt_ip) === bareAddress(ip) && Number(h.ssh_port ?? 22) === Number(sshPort));
  const foreign = sameTarget.filter((h) => !own.test(h.hostname));
  if (foreign.length > 0) {
    throw new Error(`${ip}:${sshPort} is used by host(s) this test did not create (${foreign.map((h) => h.hostname).join(', ')}); free it or point the test elsewhere`);
  }
  for (const h of sameTarget) {
    const del = await fetch(`${apiBase}/hosts/${h.id}`, { method: 'DELETE', headers });
    if (del.ok) continue;
    const put = await fetch(`${apiBase}/hosts/${h.id}`, { method: 'PUT', headers, body: JSON.stringify({ mgmtIp: null, enabled: false }) });
    if (!put.ok) throw new Error(`releaseTestMgmtIp: could not release ${h.hostname} (${del.status}, then PUT ${put.status}: ${await put.text()})`);
  }
  return sameTarget.length;
}
