import { mkdirSync, existsSync, readFileSync, rmSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import process from 'node:process';
import { setTimeout as delay } from 'node:timers/promises';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, '..');
const composeFile = path.join(repoRoot, 'tests', 'docker-ssh-integration', 'docker-compose.yml');
const runtimeDir = path.join(repoRoot, 'tests', 'docker-ssh-integration', '.runtime');
const keyDir = path.join(runtimeDir, 'keys');
const privateKeyPath = path.join(keyDir, 'id_ed25519');
const publicKeyPath = `${privateKeyPath}.pub`;
const projectName = 'segmentra-it';
const apiBase = 'http://127.0.0.1:18080/api';
const keepStack = process.argv.includes('--keep');
// First three octets of the stack's /24 (SEGMENTRA_IT_NET, default 172.29.0). Change it when another Docker
// network already uses that range ("Pool overlaps with other one on this address space"). docker compose reads
// the same variable from the environment it inherits.
const NET = process.env.SEGMENTRA_IT_NET || '172.29.0';
if (!/^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){2}$/.test(NET)) {
  throw new Error(`SEGMENTRA_IT_NET must be three octets such as 172.29.0, got "${NET}"`);
}
process.env.SEGMENTRA_IT_NET = NET;
const NET_RE = NET.replace(/\./g, '\\.');

const users = {
  admin: { username: 'admin', password: 'admin123' },
  operator: { username: 'operator-it', password: 'Operator123!' },
  approver: { username: 'approver-it', password: 'Approver123!' }
};

const hosts = [
  { name: 'target-a', ip: `${NET}.31`, service: 'target-a', allowFrom: `${NET}.32/32` },
  { name: 'target-b', ip: `${NET}.32`, service: 'target-b', allowFrom: `${NET}.33/32` },
  { name: 'target-c', ip: `${NET}.33`, service: 'target-c', allowFrom: null }
];

function log(message) {
  console.log(`[integration] ${message}`);
}

function run(command, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      cwd: repoRoot,
      stdio: options.stdio ?? ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, ...(options.env ?? {}) }
    });

    let stdout = '';
    let stderr = '';

    if (child.stdout) child.stdout.on('data', (data) => { stdout += data.toString(); });
    if (child.stderr) child.stderr.on('data', (data) => { stderr += data.toString(); });

    child.on('error', reject);
    child.on('close', (code) => {
      if (code === 0 || options.allowFailure) {
        resolve({ code: code ?? 0, stdout, stderr });
      } else {
        const error = new Error(`${command} ${args.join(' ')} failed with exit code ${code}\n${stderr || stdout}`);
        error.stdout = stdout;
        error.stderr = stderr;
        reject(error);
      }
    });
  });
}

function composeArgs(...args) {
  return ['compose', '-f', composeFile, '-p', projectName, ...args];
}

async function dockerCompose(...args) {
  return run('docker', composeArgs(...args));
}

async function dockerComposeAllowFailure(...args) {
  return run('docker', composeArgs(...args), { allowFailure: true });
}

async function ensureDocker() {
  log('Checking Docker CLI and daemon availability');
  await run('docker', ['version']);
  await run('docker', ['compose', 'version']);
}

async function ensureSshKey() {
  mkdirSync(keyDir, { recursive: true });
  if (existsSync(privateKeyPath) && existsSync(publicKeyPath)) return;

  log('Generating an ephemeral integration SSH keypair');
  await run('ssh-keygen', ['-t', 'ed25519', '-N', '', '-f', privateKeyPath, '-C', 'segmentra-integration']);
}

async function resetStack() {
  log('Removing any previous integration stack');
  await dockerComposeAllowFailure('down', '-v', '--remove-orphans');
  rmSync(runtimeDir, { recursive: true, force: true });
  mkdirSync(runtimeDir, { recursive: true });
}

async function pullBaseImage() {
  log('Pulling alpine:3.20 (debian:bookworm-slim is pulled by the target-d build)');
  try {
    await run('docker', ['pull', 'alpine:3.20']);
  } catch (error) {
    const inspect = await run('docker', ['image', 'inspect', 'alpine:3.20'], { allowFailure: true });
    if (inspect.code === 0) {
      log('Docker registry is unavailable, continuing with the locally cached alpine:3.20 image');
      return;
    }
    throw error;
  }
}

async function startInfrastructure() {
  log('Building and starting the Docker integration stack');
  await dockerCompose('up', '-d', '--build', 'db', 'target-a', 'target-b', 'target-c', 'target-d', 'ansible-runner', 'siem-receiver');
  await dockerCompose('build', 'api');
  await dockerCompose('run', '--rm', 'api', 'npm', 'run', 'migrate:up', '-w', '@segmentra/db');
  await dockerCompose('run', '--rm', 'api', 'npm', 'run', 'seed', '-w', '@segmentra/db');
  await dockerCompose('up', '-d', '--build', 'api');
}

async function waitForApi() {
  log('Waiting for the API health endpoint');
  for (let attempt = 0; attempt < 60; attempt += 1) {
    try {
      const response = await fetch(`${apiBase}/health`);
      if (response.ok) return;
    } catch {
      // keep polling
    }
    await delay(2000);
  }
  throw new Error('API did not become healthy within 120 seconds');
}

async function apiRequest(method, pathname, { token, body, expectedStatus } = {}) {
  const response = await fetch(`${apiBase}${pathname}`, {
    method,
    headers: {
      'content-type': 'application/json',
      ...(token ? { authorization: `Bearer ${token}` } : {})
    },
    body: body === undefined ? undefined : JSON.stringify(body)
  });

  if (expectedStatus && response.status !== expectedStatus) {
    const text = await response.text();
    throw new Error(`${method} ${pathname} expected ${expectedStatus} but got ${response.status}: ${text}`);
  }

  if (!response.ok) {
    const text = await response.text();
    throw new Error(`${method} ${pathname} failed with ${response.status}: ${text}`);
  }

  return response.json();
}

async function login(username, password) {
  const data = await apiRequest('POST', '/auth/login', {
    body: { username, password }
  });
  return data.token;
}

async function ensureLocalUser(adminToken, user, roles) {
  const response = await fetch(`${apiBase}/admin/users`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${adminToken}`,
      'content-type': 'application/json'
    },
    body: JSON.stringify({
      username: user.username,
      displayName: user.username,
      password: user.password,
      roles,
      isActive: true
    })
  });

  if (response.status === 201 || response.status === 409) return;
  const text = await response.text();
  throw new Error(`Failed to ensure local user ${user.username}: ${response.status} ${text}`);
}

async function prepareUsersAndSettings() {
  const adminToken = await login(users.admin.username, users.admin.password);
  await ensureLocalUser(adminToken, users.operator, ['operator']);
  await ensureLocalUser(adminToken, users.approver, ['approver']);

  const operatorToken = await login(users.operator.username, users.operator.password);
  const approverToken = await login(users.approver.username, users.approver.password);

  const vlan = await apiRequest('POST', '/vlans', {
    token: adminToken,
    body: {
      vlanTag: 999,
      name: 'integration-mgmt',
      description: 'Integration management subnet',
      subnet: `${NET}.0/24`
    }
  });

  await apiRequest('PUT', '/admin/management-vlan-setting', {
    token: adminToken,
    body: { vlanId: vlan.vlan.id }
  });

  await apiRequest('PUT', '/admin/executor-setting', {
    token: adminToken,
    body: { executor: 'ssh' }
  });

  return { adminToken, operatorToken, approverToken };
}

async function createHosts(operatorToken) {
  const createdHosts = [];
  for (const host of hosts) {
    const response = await apiRequest('POST', '/hosts', {
      token: operatorToken,
      body: {
        hostname: host.name,
        mgmtIp: host.ip,
        sshPort: 22,
        firewallBackend: 'iptables',
        enabled: true
      }
    });
    createdHosts.push({ ...host, id: response.host.id });
  }
  return createdHosts;
}

async function createPolicies(operatorToken, approverToken, createdHosts) {
  const policies = [];

  for (const host of createdHosts) {
    const policySetResponse = await apiRequest('POST', '/policy-sets', {
      token: operatorToken,
      body: {
        name: `Integration policy ${host.name}`,
        description: `Integration ACL for ${host.name}`,
        scopeType: 'HOST_LIST',
        hostIds: [host.id]
      }
    });

    const versionResponse = await apiRequest('POST', `/policy-sets/${policySetResponse.policySet.id}/versions`, {
      token: operatorToken,
      body: {
        changeSummary: `Integration ACL for ${host.name}`,
        interfaceScopeType: 'ALL_INTERFACES'
      }
    });

    if (host.allowFrom) {
      await apiRequest('POST', `/policy-versions/${versionResponse.version.id}/rules`, {
        token: operatorToken,
        body: {
          orderIndex: 10,
          direction: 'IN',
          action: 'ALLOW',
          protocol: 'icmp',
          sourceType: 'CIDR',
          sourceValue: host.allowFrom,
          logMode: 'NONE',
          comment: `allow-${host.allowFrom.replace('/', '-')}`,
          usePolicyInterfaceScope: true
        }
      });
    }

    // A host without allowFrom gets a version with no rules on purpose (default deny + SSH baseline only).
    await apiRequest('POST', `/policy-versions/${versionResponse.version.id}/submit-approval`, {
      token: operatorToken,
      body: host.allowFrom ? {} : { allowEmpty: true }
    });

    await apiRequest('POST', `/policy-versions/${versionResponse.version.id}/approve`, {
      token: approverToken,
      body: {}
    });

    policies.push({
      hostName: host.name,
      hostId: host.id,
      hostIp: host.ip,
      hostService: host.service,
      allowFrom: host.allowFrom,
      versionId: versionResponse.version.id
    });
  }

  return policies;
}

async function createGlobalCredential(adminToken, authMode) {
  if (authMode === 'PASSWORD') {
    await apiRequest('POST', '/ssh-credentials', {
      token: adminToken,
      body: {
        name: `integration-password-${Date.now()}`,
        username: 'segmentra',
        authMethod: 'PASSWORD',
        password: 'segmentra123!',
        scopeType: 'GLOBAL'
      }
    });
    return;
  }

  await apiRequest('POST', '/ssh-credentials', {
    token: adminToken,
    body: {
      name: `integration-key-${Date.now()}`,
      username: 'segmentra',
      authMethod: 'KEY',
      privateKeyPem: readFileSync(privateKeyPath, 'utf8'),
      scopeType: 'GLOBAL'
    }
  });
}

async function startDeployment(operatorToken, versionId, hostId) {
  const created = await apiRequest('POST', '/deployments', {
    token: operatorToken,
    body: {
      policyVersionId: versionId,
      mode: 'FULL',
      targetQuery: {
        hosts: [hostId],
        tags: [],
        vlans: []
      }
    }
  });

  await apiRequest('POST', `/deployments/${created.deployment.id}/start`, {
    token: operatorToken,
    body: { acceptReadinessNotes: true }
  });

  return created.deployment.id;
}

async function waitForDeployment(operatorToken, deploymentId) {
  for (let attempt = 0; attempt < 90; attempt += 1) {
    const current = await apiRequest('GET', `/deployments/${deploymentId}`, { token: operatorToken });
    const status = current.deployment.status;
    if (['SUCCEEDED', 'FAILED', 'PARTIAL'].includes(status)) {
      const hostStatuses = await apiRequest('GET', `/deployments/${deploymentId}/hosts`, { token: operatorToken });
      return { deployment: current.deployment, hostStatuses: hostStatuses.hosts };
    }
    await delay(2000);
  }
  throw new Error(`Deployment ${deploymentId} did not finish in time`);
}

async function runDeploymentRound(name, adminToken, operatorToken, policies) {
  log(`Running ${name} deployment round`);
  await createGlobalCredential(adminToken, name);

  for (const policy of policies) {
    const deploymentId = await startDeployment(operatorToken, policy.versionId, policy.hostId);
    const result = await waitForDeployment(operatorToken, deploymentId);

    if (result.deployment.status !== 'SUCCEEDED') {
      throw new Error(`${name} deployment for ${policy.hostName} finished as ${result.deployment.status}`);
    }

    const hostFailures = result.hostStatuses.filter((hostStatus) => hostStatus.status !== 'SUCCEEDED');
    if (hostFailures.length > 0) {
      throw new Error(`${name} deployment for ${policy.hostName} did not succeed on all hosts`);
    }
  }
}

async function execInService(service, ...args) {
  return dockerCompose('exec', '-T', service, ...args);
}

const FOREIGN_RULE_PATTERNS = [
  /^:DOCKER-USER /m,
  /^-A FORWARD -j DOCKER-USER$/m,
  /^-A DOCKER-USER -j RETURN$/m,
  /^:f2b-sshd /m,
  /^-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd$/m,
  /^-A f2b-sshd -j RETURN$/m
];

/** Simulate other tools (Docker, fail2ban) owning rules on the targets; Segmentra must leave them alone. */
async function seedForeignRules(policies) {
  log('Seeding fake Docker / fail2ban chains on each target');
  for (const policy of policies) {
    const script = [
      'iptables -N DOCKER-USER',
      'iptables -A DOCKER-USER -j RETURN',
      'iptables -A FORWARD -j DOCKER-USER',
      'iptables -N f2b-sshd',
      'iptables -A f2b-sshd -j RETURN',
      'iptables -I INPUT 1 -p tcp -m multiport --dports 22 -j f2b-sshd'
    ].join(' && ');
    await execInService(policy.hostService, 'sh', '-c', script);
  }
}

function countLines(text, line) {
  return text.split('\n').filter((l) => l.trim() === line).length;
}

async function verifyIptablesState(policies) {
  log('Inspecting deployed iptables rules in each target');
  for (const policy of policies) {
    const { stdout } = await execInService(policy.hostService, 'iptables-save');
    if (!new RegExp(String.raw`-A SEGMENTRA-IN\b[^\n]*-s ${NET_RE}\.0\/24\b[^\n]*-p tcp\b[^\n]*--dport 22\b[^\n]*-j RETURN`).test(stdout)) {
      throw new Error(`Missing management SSH baseline on ${policy.hostName}`);
    }
    if (countLines(stdout, '-A INPUT -j SEGMENTRA-IN') !== 1 || countLines(stdout, '-A OUTPUT -j SEGMENTRA-OUT') !== 1) {
      throw new Error(`INPUT/OUTPUT jumps to SEGMENTRA-IN/OUT must exist exactly once on ${policy.hostName}`);
    }
    if (!/^:INPUT ACCEPT /m.test(stdout)) {
      throw new Error(`Built-in INPUT policy was changed on ${policy.hostName}`);
    }
    if (!/^-A SEGMENTRA-IN [^\n]*-j DROP$/m.test(stdout.split('\n').filter((l) => l.startsWith('-A SEGMENTRA-IN ')).pop() ?? '')) {
      throw new Error(`SEGMENTRA-IN must end with the default DROP on ${policy.hostName}`);
    }
    for (const re of FOREIGN_RULE_PATTERNS) {
      if (!re.test(stdout)) throw new Error(`Foreign (Docker/fail2ban) rule ${re} was removed on ${policy.hostName}`);
    }

    if (policy.allowFrom) {
      const escapedSource = policy.allowFrom.replaceAll('.', '\\.').replace('/', '\\/');
      if (!new RegExp(`-A SEGMENTRA-IN\\b[^\\n]*-s ${escapedSource}\\b[^\\n]*-p icmp\\b[^\\n]*-j RETURN`).test(stdout)) {
        throw new Error(`Missing expected ICMP allow rule on ${policy.hostName}`);
      }
    } else if (/-A SEGMENTRA-IN [^\n]*-p icmp [^\n]*-j RETURN/.test(stdout)) {
      throw new Error(`Unexpected ICMP allow rule found on ${policy.hostName}`);
    }
  }
}

async function complianceStatus(token, hostId) {
  const result = await apiRequest('GET', `/compliance/hosts/${hostId}`, { token });
  return result;
}

async function verifyCompliance(operatorToken, policies) {
  log('Checking drift detection (compliance) for each target');
  for (const policy of policies) {
    const before = await complianceStatus(operatorToken, policy.hostId);
    if (before.status !== 'compliant') {
      throw new Error(`Expected ${policy.hostName} to be compliant right after deployment, got ${before.status}: ${before.message ?? before.error ?? ''}`);
    }
    // Churn by other tools must not count as drift
    await execInService(policy.hostService, 'sh', '-c', 'iptables -I DOCKER-USER 1 -s 10.99.0.0/16 -j RETURN && iptables -N DOCKER-ISOLATION-STAGE-1 && iptables -A FORWARD -j DOCKER-ISOLATION-STAGE-1');
    const churned = await complianceStatus(operatorToken, policy.hostId);
    if (churned.status !== 'compliant') {
      throw new Error(`Docker chain churn was reported as drift on ${policy.hostName}: ${churned.status} ${churned.message ?? ''}`);
    }
    await execInService(policy.hostService, 'sh', '-c', 'iptables -D DOCKER-USER -s 10.99.0.0/16 -j RETURN && iptables -D FORWARD -j DOCKER-ISOLATION-STAGE-1 && iptables -X DOCKER-ISOLATION-STAGE-1');
  }
}

async function verifyDriftOnMissingJump(operatorToken, policy) {
  log(`Removing the OUTPUT jump on ${policy.hostName} to confirm drift is reported`);
  await execInService(policy.hostService, 'iptables', '-D', 'OUTPUT', '-j', 'SEGMENTRA-OUT');
  const drifted = await complianceStatus(operatorToken, policy.hostId);
  if (drifted.status !== 'drifted') {
    throw new Error(`Expected drifted after removing the OUTPUT jump on ${policy.hostName}, got ${drifted.status}`);
  }
  await execInService(policy.hostService, 'iptables', '-I', 'OUTPUT', '1', '-j', 'SEGMENTRA-OUT');
}

async function assertPing(sourceService, destinationIp, shouldSucceed) {
  const result = await dockerComposeAllowFailure('exec', '-T', sourceService, 'ping', '-c', '1', '-W', '1', destinationIp);
  const succeeded = result.code === 0;
  if (succeeded !== shouldSucceed) {
    throw new Error(`Ping ${sourceService} -> ${destinationIp} expected ${shouldSucceed ? 'success' : 'failure'} but got ${succeeded ? 'success' : 'failure'}`);
  }
}

async function verifyPingMatrix() {
  log('Running live ping checks between the targets');
  await assertPing('target-b', `${NET}.31`, true);
  await assertPing('target-a', `${NET}.32`, false);
  await assertPing('target-c', `${NET}.32`, true);
  await assertPing('target-b', `${NET}.33`, false);
  await assertPing('target-a', `${NET}.33`, false);
}

// ---------------------------------------------------------------------------------------------
// target-d: Debian with rsyslog and python3 (see docker-compose.yml). Covers the Ansible executor,
// Firewall Learning and Policy Impact Analysis sessions with real captured traffic.
// ---------------------------------------------------------------------------------------------

const debianTarget = { name: 'target-d', ip: `${NET}.34`, service: 'target-d' };

async function execInServiceAllowFailure(service, ...args) {
  return dockerComposeAllowFailure('exec', '-T', service, ...args);
}

async function createDebianHostAndPolicy(operatorToken, approverToken, adminToken) {
  log(`Registering ${debianTarget.name} and its policy (tcp/8080 from target-b, ICMP from target-a)`);
  const hostResponse = await apiRequest('POST', '/hosts', {
    token: adminToken,
    body: { hostname: debianTarget.name, mgmtIp: debianTarget.ip, sshPort: 22, firewallBackend: 'iptables', enabled: true }
  });
  const hostId = hostResponse.host.id;

  const readiness = await apiRequest('POST', `/host-readiness/hosts/${hostId}/check`, { token: operatorToken });
  if ((readiness.errors ?? []).length > 0) {
    throw new Error(`Readiness check on ${debianTarget.name} reported errors: ${JSON.stringify(readiness.errors)}`);
  }
  if ((readiness.warnings ?? []).some((w) => /python/i.test(w))) {
    throw new Error(`Readiness check on ${debianTarget.name} did not find python3: ${JSON.stringify(readiness.warnings)}`);
  }

  const policySet = await apiRequest('POST', '/policy-sets', {
    token: operatorToken,
    body: { name: `Integration policy ${debianTarget.name}`, description: 'Ansible, learning and impact analysis', scopeType: 'HOST_LIST', hostIds: [hostId] }
  });
  const version = await apiRequest('POST', `/policy-sets/${policySet.policySet.id}/versions`, {
    token: operatorToken,
    body: { changeSummary: 'Integration rules', interfaceScopeType: 'ALL_INTERFACES' }
  });
  const versionId = version.version.id;
  const rule = (orderIndex, protocol, ports, sourceValue, comment) => apiRequest('POST', `/policy-versions/${versionId}/rules`, {
    token: operatorToken,
    body: { orderIndex, direction: 'IN', action: 'ALLOW', protocol, ...(ports ? { ports } : {}), sourceType: 'CIDR', sourceValue, logMode: 'NONE', comment, usePolicyInterfaceScope: true }
  });
  await rule(10, 'tcp', '8080', `${NET}.32/32`, 'web-from-b');
  await rule(20, 'icmp', null, `${NET}.31/32`, 'ping-from-a');
  await apiRequest('POST', `/policy-versions/${versionId}/submit-approval`, { token: operatorToken, body: {} });
  await apiRequest('POST', `/policy-versions/${versionId}/approve`, { token: approverToken, body: {} });

  return { hostId, versionId };
}

async function setExecutor(adminToken, executor) {
  await apiRequest('PUT', '/admin/executor-setting', { token: adminToken, body: { executor } });
}

async function startListener() {
  await execInService(debianTarget.service, 'sh', '-c', 'pkill -x nc 2>/dev/null; (nc -l -k -p 8080 >/dev/null 2>&1 &); sleep 0.3');
}

async function tcpOpen(sourceService, port) {
  const result = await execInServiceAllowFailure(sourceService, 'nc', '-z', '-w', '2', debianTarget.ip, String(port));
  return result.code === 0;
}

async function verifyDebianTraffic() {
  await startListener();
  if (!(await tcpOpen('target-b', 8080))) throw new Error('target-b -> target-d:8080 should be allowed');
  if (await tcpOpen('target-a', 8080)) throw new Error('target-a -> target-d:8080 should be blocked');
  await assertPing('target-a', debianTarget.ip, true);
  await assertPing('target-c', debianTarget.ip, false);
}

/** Ansible executor: the API runs the playbook with `docker exec` in the ansible-runner container. */
async function runAnsibleRound(adminToken, operatorToken, policy) {
  log('Running the Ansible executor deployment round on target-d');
  await setExecutor(adminToken, 'ansible');
  try {
    const deploymentId = await startDeployment(operatorToken, policy.versionId, policy.hostId);
    const result = await waitForDeployment(operatorToken, deploymentId);
    if (result.deployment.status !== 'SUCCEEDED') {
      throw new Error(`Ansible deployment finished as ${result.deployment.status}: ${JSON.stringify(result.hostStatuses).slice(0, 800)}`);
    }
    const recap = await run('docker', ['exec', 'segmentra-it-ansible-runner', 'sh', '-c', `cat /bundles/${deploymentId}/ansible.*.stdout.log`]);
    if (!/PLAY RECAP[\s\S]*target-d\s+:\s+ok=\d+\s+changed=[1-9]\d*\s+unreachable=0\s+failed=0/.test(recap.stdout)) {
      throw new Error('The Ansible play recap for target-d is missing or reports failures');
    }
    const secrets = await run('docker', ['exec', 'segmentra-it-ansible-runner', 'sh', '-c', `ls -A /bundles/${deploymentId}`]);
    if (/\.secrets/.test(secrets.stdout)) throw new Error('The SSH key material was left behind in the bundle after the Ansible run');

    const { stdout } = await execInService(debianTarget.service, 'iptables-save');
    if (!new RegExp(String.raw`-A SEGMENTRA-IN -s ${NET_RE}\.32\/32 -p tcp -m tcp --dport 8080 [^\n]*-j RETURN`).test(stdout)) throw new Error('Missing tcp/8080 allow rule on target-d');
    if (!new RegExp(String.raw`-A SEGMENTRA-IN -s ${NET_RE}\.31\/32 -p icmp [^\n]*-j RETURN`).test(stdout)) throw new Error('Missing ICMP allow rule on target-d');
    if (countLines(stdout, '-A INPUT -j SEGMENTRA-IN') !== 1) throw new Error('INPUT jump to SEGMENTRA-IN must exist exactly once on target-d');
    await verifyDebianTraffic();

    const compliance = await complianceStatus(operatorToken, policy.hostId);
    if (compliance.status !== 'compliant') throw new Error(`target-d should be compliant after the Ansible deployment, got ${compliance.status}`);
  } finally {
    await setExecutor(adminToken, 'ssh');
  }
}

async function generateLearningTraffic() {
  await startListener();
  for (let i = 0; i < 3; i += 1) {
    await execInServiceAllowFailure('target-a', 'ping', '-c', '1', '-W', '1', debianTarget.ip);
    await tcpOpen('target-b', 8080);
    await tcpOpen('target-c', 8080);
    await tcpOpen('target-c', 9999);
  }
  await delay(2000);
}

function flowMatches(flows, predicate) {
  return flows.some((f) => f.direction === 'IN' && f.destinationIp === debianTarget.ip && predicate(f));
}

function assertCapturedFlows(flows, context) {
  if (!flowMatches(flows, (f) => f.sourceIp === `${NET}.31` && f.protocol === 'icmp')) throw new Error(`${context}: ICMP from target-a was not captured`);
  if (!flowMatches(flows, (f) => f.sourceIp === `${NET}.32` && f.protocol === 'tcp' && f.destinationPort === 8080)) throw new Error(`${context}: tcp/8080 from target-b was not captured`);
  if (!flowMatches(flows, (f) => f.sourceIp === `${NET}.33` && f.protocol === 'tcp' && f.destinationPort === 9999)) throw new Error(`${context}: tcp/9999 from target-c was not captured`);
}

async function assertEnforcedRulesRestored(context) {
  const { stdout } = await execInService(debianTarget.service, 'iptables-save');
  const inChain = stdout.split('\n').filter((l) => l.startsWith('-A SEGMENTRA-IN '));
  if (inChain.some((l) => /FW-AUDIT/.test(l))) throw new Error(`${context}: log-only rules are still active on target-d`);
  if (!/-j DROP$/.test(inChain[inChain.length - 1] ?? '')) throw new Error(`${context}: SEGMENTRA-IN does not end with the enforced DROP on target-d`);
  if (!new RegExp(String.raw`-A SEGMENTRA-IN -s ${NET_RE}\.32\/32 -p tcp -m tcp --dport 8080 [^\n]*-j RETURN`).test(stdout)) throw new Error(`${context}: the enforced tcp/8080 rule was not restored on target-d`);
}

/**
 * Firewall Learning: log-only rules, traffic, restore through the API, parsed flows. With
 * `rsyslogDropInDisabled` the host's rsyslog ignores /etc/rsyslog.d, so the session has to fall
 * back to reading the kernel log file (hosts without a working drop-in, or without rsyslog).
 */
async function verifyLearningSession(operatorToken, policy, { rsyslogDropInDisabled = false } = {}) {
  const context = rsyslogDropInDisabled ? 'Learning session (kernel log fallback)' : 'Learning session (rsyslog)';
  log(`${context} on target-d`);
  if (rsyslogDropInDisabled) {
    await execInService(debianTarget.service, 'sh', '-c', 'cp /etc/rsyslog.conf /etc/rsyslog.conf.it && sed -i "s/^\\$IncludeConfig/#\\$IncludeConfig/" /etc/rsyslog.conf && pkill -x rsyslogd; sleep 1; rm -f /run/rsyslogd.pid; rsyslogd');
  }
  try {
    const started = await apiRequest('POST', '/troubleshoot/audit/start', { token: operatorToken, body: { hosts: [policy.hostId], durationMinutes: 5 } });
    const result = started.results[0];
    if (result.status !== 'RUNNING') throw new Error(`${context} did not start: ${result.error}`);
    const { stdout } = await execInService(debianTarget.service, 'iptables-save');
    if (!/-A SEGMENTRA-IN [^\n]*-j LOG --log-prefix "FW-AUDIT: ALLOW: catch-all: "/.test(stdout)) throw new Error(`${context}: the log-only catch-all rule is not active on target-d`);
    if (/-A SEGMENTRA-IN [^\n]*-j DROP/.test(stdout)) throw new Error(`${context}: a DROP rule is active during the learning session`);

    await generateLearningTraffic();
    const restored = await apiRequest('POST', `/troubleshoot/audit/sessions/${result.sessionId}/restore`, { token: operatorToken, body: {} });
    if (!restored.success || !(restored.entryCount > 0)) throw new Error(`${context}: no log entries were collected (${JSON.stringify(restored).slice(0, 300)})`);
    assertCapturedFlows(restored.flows, context);
    const session = await apiRequest('GET', `/troubleshoot/audit/sessions/${result.sessionId}`, { token: operatorToken });
    if ((session.session?.status ?? session.status) !== 'COMPLETED') throw new Error(`${context}: session status is ${session.session?.status ?? session.status}`);
    await assertEnforcedRulesRestored(context);
    await verifyDebianTraffic();
  } finally {
    if (rsyslogDropInDisabled) {
      await execInServiceAllowFailure(debianTarget.service, 'sh', '-c', 'mv /etc/rsyslog.conf.it /etc/rsyslog.conf; pkill -x rsyslogd; sleep 1; rm -f /run/rsyslogd.pid; rsyslogd');
    }
  }
}

/** Policy Impact Analysis: the approved version in log-only mode, traffic, stop, analysis against the rules. */
async function verifyPolicyTestSession(operatorToken, policy) {
  log('Policy Impact Analysis session on target-d');
  const started = await apiRequest('POST', '/policy-test/start', { token: operatorToken, body: { policyVersionId: policy.versionId, hostId: policy.hostId, durationMinutes: 5 } });
  const sessionId = started.session.id;
  const { stdout } = await execInService(debianTarget.service, 'iptables-save');
  if (!/--log-prefix "FW-AUDIT: ALLOW web-from-b: "/.test(stdout)) throw new Error('Policy test: the log-only version of the tcp/8080 rule is not active on target-d');

  await generateLearningTraffic();
  const peek = await apiRequest('POST', `/policy-test/sessions/${sessionId}/collect-logs`, { token: operatorToken, body: {} });
  if (!(peek.entryCount > 0)) throw new Error('Policy test: collecting logs while the test runs returned no entries');
  await generateLearningTraffic();
  const stopped = await apiRequest('POST', `/policy-test/sessions/${sessionId}/stop`, { token: operatorToken, body: {} });
  if (!(stopped.entryCount > peek.entryCount)) throw new Error(`Policy test: stop collected ${stopped.entryCount} entries, not more than the ${peek.entryCount} seen earlier`);
  const analysed = await apiRequest('POST', `/policy-test/sessions/${sessionId}/analyze`, { token: operatorToken, body: {} });
  const summary = analysed.analysis.summary;
  if (!(summary.totalFlows > 0 && summary.matched > 0)) throw new Error(`Policy test: unexpected analysis summary ${JSON.stringify(summary)}`);
  if (!(summary.unexpectedAllows > 0)) throw new Error('Policy test: the tcp/9999 and target-c flows should be reported as blocked by default-deny');
  if (summary.unexpectedBlocks !== 0) throw new Error(`Policy test: ${summary.unexpectedBlocks} flows hit DENY rules, expected none`);
  await assertEnforcedRulesRestored('Policy test');
  await verifyDebianTraffic();
}

/**
 * The cases behind "pinged the host, firewall saw it, 0 logs": a host with nothing readable must say so,
 * rsyslog without kernel input must fall back, and Peek at Logs must show accepted and denied lines.
 */
async function verifyLogSources(operatorToken, policies, debianPolicy) {
  log('Log sources: host without any readable kernel log');
  const alpine = policies.find((p) => p.hostname === 'target-b') ?? policies[1];
  const start = await apiRequest('POST', '/policy-test/start', { token: operatorToken, body: { policyVersionId: alpine.versionId, hostId: alpine.hostId, durationMinutes: 5 } });
  if (start.logSource !== 'none' || !/no kernel log Segmentra can read/.test(start.message)) throw new Error(`Log sources: the start did not warn: ${JSON.stringify(start).slice(0, 300)}`);
  const empty = await apiRequest('POST', `/policy-test/sessions/${start.session.id}/collect-logs`, { token: operatorToken, body: {} });
  if (!/no kernel log Segmentra can read/.test(empty.message)) throw new Error(`Log sources: the collection did not explain 0 entries: ${empty.message}`);
  const stoppedEmpty = await apiRequest('POST', `/policy-test/sessions/${start.session.id}/stop`, { token: operatorToken, body: {} });
  if (!/no kernel log Segmentra can read/.test(stoppedEmpty.message)) throw new Error(`Log sources: stop did not explain 0 entries: ${stoppedEmpty.message}`);
  const none = await apiRequest('GET', `/compliance/hosts/${alpine.hostId}/firewall-logs`, { token: operatorToken });
  if (none.source !== 'none') throw new Error(`Log sources: Peek at Logs reported ${none.source} on a host with no kernel log`);

  log('Log sources: rsyslog running without kernel input (dmesg fallback)');
  await execInService(debianTarget.service, 'sh', '-c', 'sed -i "/imklog/s/^/#/" /etc/rsyslog.conf; pkill -x rsyslogd; sleep 1; rm -f /run/rsyslogd.pid; rsyslogd');
  try {
    const started = await apiRequest('POST', '/policy-test/start', { token: operatorToken, body: { policyVersionId: debianPolicy.versionId, hostId: debianPolicy.hostId, durationMinutes: 5 } });
    await generateLearningTraffic();
    const peek = await apiRequest('POST', `/policy-test/sessions/${started.session.id}/collect-logs`, { token: operatorToken, body: {} });
    if (!(peek.entryCount > 0)) throw new Error('Log sources: nothing collected from dmesg while the test runs');
    await generateLearningTraffic();
    const stopped = await apiRequest('POST', `/policy-test/sessions/${started.session.id}/stop`, { token: operatorToken, body: {} });
    if (!(stopped.entryCount > peek.entryCount)) throw new Error(`Log sources: the second collection stopped at ${stopped.entryCount} entries (first: ${peek.entryCount})`);
    await apiRequest('POST', `/policy-test/sessions/${started.session.id}/analyze`, { token: operatorToken, body: {} });
  } finally {
    await execInServiceAllowFailure(debianTarget.service, 'sh', '-c', 'sed -i "/imklog/s/^#//" /etc/rsyslog.conf; pkill -x rsyslogd; sleep 1; rm -f /run/rsyslogd.pid; rsyslogd');
  }

  log('Peek at Logs: an accepted line and the real default deny of the enforced policy');
  const { stdout: enforced } = await execInService(debianTarget.service, 'iptables-save');
  if (!/-A SEGMENTRA-IN [^\n]*limit[^\n]*--log-prefix "SEGMENTRA: DENY default: "/.test(enforced)) throw new Error('Default deny logging: the rate-limited LOG rule is not deployed on target-d');
  await execInService(debianTarget.service, 'sh', '-c', `iptables -I SEGMENTRA-IN 1 -s ${NET}.31 -p icmp -j LOG --log-prefix "SEGMENTRA: ALLOW it-ping: "`);
  try {
    await execInServiceAllowFailure('target-c', 'ping', '-c', '1', '-W', '1', debianTarget.ip);
    await execInServiceAllowFailure('target-a', 'ping', '-c', '1', '-W', '1', debianTarget.ip);
    await new Promise((r) => setTimeout(r, 1500));
    const logs = await apiRequest('GET', `/compliance/hosts/${debianPolicy.hostId}/firewall-logs?limit=1000`, { token: operatorToken });
    const find = (rule) => logs.entries.find((e) => e.rule === rule && e.sourceIp === (rule === 'default' ? `${NET}.33` : `${NET}.31`));
    if (find('default')?.action !== 'DENY' || find('default')?.logOnly) throw new Error(`Peek at Logs: default deny line wrong: ${JSON.stringify(find('default'))}`);
    if (await execInServiceAllowFailure('target-c', 'ping', '-c', '1', '-W', '1', debianTarget.ip).then((r) => r.code === 0)) throw new Error('Default deny logging: the ping from target-c must still be dropped');
    if (find('it-ping')?.action !== 'ALLOW' || find('it-ping')?.logOnly) throw new Error(`Peek at Logs: accepted line wrong: ${JSON.stringify(find('it-ping'))}`);
    if (!logs.entries.some((e) => e.logOnly)) throw new Error('Peek at Logs: earlier log-only lines are not marked');
  } finally {
    await execInServiceAllowFailure(debianTarget.service, 'sh', '-c', `iptables -D SEGMENTRA-IN -s ${NET}.31 -p icmp -j LOG --log-prefix "SEGMENTRA: ALLOW it-ping: "`);
  }
}

/**
 * The readiness check is compulsory before a host's first policy. Run before anything was deployed to target-c:
 * unreachable refuses, then the note about reboots has to be accepted, and nothing reaches the host until it is.
 */
async function verifyFirstDeploymentReadiness(operatorToken, policy) {
  log('Readiness check: compulsory before a first policy');
  const created = await apiRequest('POST', '/deployments', {
    token: operatorToken,
    body: { policyVersionId: policy.versionId, mode: 'FULL', targetQuery: { hosts: [policy.hostId], tags: [], vlans: [] } }
  });
  const id = created.deployment.id;
  const refused = async (expected) => {
    const res = await fetch(`${apiBase}/deployments/${id}/start`, { method: 'POST', headers: { authorization: `Bearer ${operatorToken}`, 'content-type': 'application/json' }, body: '{}' });
    const body = await res.json();
    if (res.status !== 409 || body.error !== expected) throw new Error(`Readiness check: expected ${expected}, got ${res.status} ${JSON.stringify(body).slice(0, 300)}`);
    const { stdout } = await execInService(policy.hostService, 'iptables-save');
    if (stdout.includes('SEGMENTRA')) throw new Error('Readiness check: rules reached the host although the start was refused');
    return body;
  };
  await execInService(policy.hostService, 'iptables', '-I', 'INPUT', '-p', 'tcp', '--dport', '22', '-j', 'REJECT');
  try {
    const blocked = await refused('readiness_blocked');
    if (blocked.blocked[0]?.hostname !== policy.hostName) throw new Error(`Readiness check: wrong host refused: ${JSON.stringify(blocked.blocked)}`);
  } finally {
    await execInService(policy.hostService, 'iptables', '-D', 'INPUT', '-p', 'tcp', '--dport', '22', '-j', 'REJECT');
  }
  const noted = await refused('readiness_notes');
  if (!/survive a reboot/.test(noted.notes[0]?.messages?.[0] ?? '')) throw new Error(`Readiness check: note missing: ${JSON.stringify(noted.notes)}`);
  await apiRequest('POST', `/deployments/${id}/cancel`, { token: operatorToken, body: {} });
}

/** A host that already has a successful deployment does not go through the check again. */
async function verifyManagedHostSkipsReadiness(operatorToken, policy) {
  log('Readiness check: not repeated for a host already deployed to');
  const created = await apiRequest('POST', '/deployments', {
    token: operatorToken,
    body: { policyVersionId: policy.versionId, mode: 'FULL', targetQuery: { hosts: [policy.hostId], tags: [], vlans: [] } }
  });
  // The list shows the policy by name and version, and can be searched that way.
  const found = await apiRequest('GET', `/deployments?search=${encodeURIComponent('Integration policy target-c v1')}`, { token: operatorToken });
  const row = found.deployments.find((d) => d.id === created.deployment.id);
  if (row?.policy_set_name !== 'Integration policy target-c' || row?.version_number !== 1) throw new Error(`Deployments list: policy name and version missing: ${JSON.stringify(row)?.slice(0, 200)}`);
  if (found.pagination.total !== found.deployments.length) throw new Error('Deployments list: the count does not match the search');
  await apiRequest('POST', `/deployments/${created.deployment.id}/start`, { token: operatorToken, body: {} });
  const done = await waitForDeployment(operatorToken, created.deployment.id);
  if (done.deployment.status !== 'SUCCEEDED') throw new Error(`Readiness check: redeployment ended as ${done.deployment.status}`);
}

/**
 * Scheduled deployments have nobody to answer the readiness check: a host that is not ready fails the run and
 * notifies, a note about reboots is recorded and the run goes ahead. Uses a host record that never had a deployment.
 */
async function verifyScheduledReadiness(adminToken, operatorToken, approverToken) {
  log('Readiness check: scheduled deployments');
  // A second address on target-c: management IPs are unique in the inventory (409 mgmt_ip_taken), so the fresh
  // host record cannot reuse target-c's own address.
  await execInService('target-c', 'sh', '-c', `dev=$(ip -o -4 addr show | awk '/ ${NET}\\.33\\//{print $2; exit}'); ip addr add ${NET}.35/24 dev "$dev"`);
  const host = (await apiRequest('POST', '/hosts', { token: adminToken, body: { hostname: 'sched-fresh', mgmtIp: `${NET}.35`, sshPort: 22, firewallBackend: 'iptables', enabled: true } })).host;
  const set = (await apiRequest('POST', '/policy-sets', { token: operatorToken, body: { name: 'Scheduled readiness', scopeType: 'HOST_LIST', hostIds: [host.id] } })).policySet;
  const version = (await apiRequest('POST', `/policy-sets/${set.id}/versions`, { token: operatorToken, body: { changeSummary: 'test', interfaceScopeType: 'ALL_INTERFACES' } })).version;
  await apiRequest('POST', `/policy-versions/${version.id}/submit-approval`, { token: operatorToken, body: { allowEmpty: true } });
  await apiRequest('POST', `/policy-versions/${version.id}/approve`, { token: approverToken, body: {} });

  // A real webhook receiver for the notification.
  const receiver = "import http.server as h\nclass R(h.BaseHTTPRequestHandler):\n  def do_POST(s):\n    b=s.rfile.read(int(s.headers.get('content-length',0)))\n    open('/tmp/webhooks.log','ab').write(b+b'\\n')\n    s.send_response(200);s.end_headers()\n  def log_message(*a):pass\nh.HTTPServer(('',8099),R).serve_forever()";
  await execInService('siem-receiver', 'sh', '-c', `touch /tmp/webhooks.log; nohup python3 -c "${receiver.replace(/"/g, '\\"')}" >/dev/null 2>&1 &`);
  await delay(1000);
  const channel = (await apiRequest('POST', '/notifications/channels', { token: adminToken, body: { name: 'it-webhook', type: 'webhook', config: { url: `http://${NET}.40:8099/hook` }, enabled: true } })).channel;
  for (const eventType of ['DEPLOYMENT_STARTED', 'DEPLOYMENT_FAILED']) {
    await apiRequest('POST', `/notifications/channels/${channel.id}/rules`, { token: adminToken, body: { eventType, enabled: true } });
  }
  const webhooks = async () => (await execInService('siem-receiver', 'cat', '/tmp/webhooks.log')).stdout;

  const schedule = async () => (await apiRequest('POST', '/deployments', {
    token: operatorToken,
    body: { policyVersionId: version.id, mode: 'FULL', scheduledAt: new Date(Date.now() + 1500).toISOString(), targetQuery: { hosts: [host.id], tags: [], vlans: [] } }
  })).deployment.id;
  const finished = async (id) => {
    for (let i = 0; i < 100; i += 1) {
      const { deployment } = await apiRequest('GET', `/deployments/${id}`, { token: operatorToken });
      if (['SUCCEEDED', 'FAILED', 'PARTIAL'].includes(deployment.status)) return deployment;
      await delay(2000);
    }
    throw new Error(`Scheduled deployment ${id} never ran`);
  };

  await execInService('target-c', 'iptables', '-I', 'INPUT', '-p', 'tcp', '--dport', '22', '-j', 'REJECT');
  const rulesBefore = (await execInService('target-c', 'iptables-save')).stdout.split('\n').filter((l) => l.startsWith('-A SEGMENTRA')).join('\n');
  let blockedId;
  try {
    blockedId = await schedule();
    const blocked = await finished(blockedId);
    if (blocked.status !== 'FAILED') throw new Error(`Scheduled, host not ready: ended as ${blocked.status}`);
  } finally {
    await execInService('target-c', 'iptables', '-D', 'INPUT', '-p', 'tcp', '--dport', '22', '-j', 'REJECT');
  }
  const rulesAfter = (await execInService('target-c', 'iptables-save')).stdout.split('\n').filter((l) => l.startsWith('-A SEGMENTRA')).join('\n');
  if (rulesAfter !== rulesBefore) throw new Error('Scheduled, host not ready: rules on the host changed');
  const hostRow = (await apiRequest('GET', `/deployments/${blockedId}/hosts`, { token: operatorToken })).hosts[0];
  if (hostRow.status !== 'FAILED' || !/Readiness check failed/.test(hostRow.message ?? '')) throw new Error(`Scheduled, host not ready: host shows ${hostRow.status} "${hostRow.message}"`);
  for (let i = 0; i < 15 && !(await webhooks()).includes('DEPLOYMENT_FAILED'); i += 1) await delay(1000);
  const sent = await webhooks();
  if (!sent.includes('DEPLOYMENT_FAILED')) throw new Error(`Scheduled, host not ready: no failure notification. Received: ${sent.slice(0, 300)}`);
  if (sent.includes('DEPLOYMENT_STARTED')) throw new Error('Scheduled, host not ready: "started" was announced although nothing ran');
  log('Readiness check: a scheduled run on a host that is not ready failed, notified and changed nothing');

  const notedId = await schedule();
  const noted = await finished(notedId);
  if (noted.status !== 'SUCCEEDED') throw new Error(`Scheduled, reboot note: ended as ${noted.status}`);
  const recorded = await auditQuery(`SELECT count(*) FROM audit_events WHERE action='DEPLOYMENT_READINESS_NOTES' AND entity_id='${notedId}'`);
  if (recorded !== '1') throw new Error(`Scheduled, reboot note: ${recorded} audit events`);
  log('Readiness check: a scheduled run with the reboot note went ahead and recorded it');
}

const SIEM_MESSAGE = /^<110>1 \S+ segmentra segmentra-audit - - \[audit@segmentra action="([^"]*)" actor="[^"]*" entityType="[^"]*" entityId="([^"]*)"/;

/** Registers the stand-in SIEM over both protocols, before the actions the test will check on. */
async function enableSiem(adminToken) {
  log('SIEM: forwarding the Audit Log to a real syslog receiver over TCP and UDP');
  const ids = {};
  for (const protocol of ['tcp', 'udp']) {
    const created = await apiRequest('POST', '/integrations', {
      token: adminToken,
      body: { type: 'siem', provider: 'syslog', name: `it-siem-${protocol}`, enabled: true, config: { host: `${NET}.40`, port: 514, protocol } }
    });
    ids[protocol] = created.integration.id;
  }
  return ids;
}

async function readSiem(protocol) {
  const { stdout } = await execInService('siem-receiver', 'cat', `/var/log/siem/${protocol}.log`);
  return stdout.split('\n').filter(Boolean);
}

async function auditQuery(sql) {
  const { stdout } = await execInService('db', 'psql', '-U', 'segmentra', '-d', 'segmentra', '-Atc', sql);
  return stdout.trim();
}

/** Every Audit Log entry arrived exactly once over each protocol, valid, without secrets; an outage is caught up on. */
async function verifySiem(adminToken, ids) {
  log('SIEM: every Audit Log entry arrived exactly once, valid and without secrets');
  for (let i = 0; i < 90 && (await auditQuery('SELECT count(*) FROM audit_events WHERE siem_forwarded_at IS NULL')) !== '0'; i += 1) await delay(1000);
  await delay(3000);
  const counted = (rows) => rows.reduce((m, k) => m.set(k, (m.get(k) ?? 0) + 1), new Map());
  const expected = counted((await auditQuery(`SELECT action || '|' || coalesce(entity_id::text, '') FROM audit_events`)).split('\n'));
  const total = [...expected.values()].reduce((a, b) => a + b, 0);
  if (total < 50) throw new Error(`SIEM: only ${total} audit events, the test did not exercise enough`);

  for (const protocol of ['tcp', 'udp']) {
    const lines = await readSiem(protocol);
    const invalid = lines.filter((l) => !SIEM_MESSAGE.test(l));
    if (invalid.length) throw new Error(`SIEM ${protocol}: ${invalid.length} messages are not valid RFC 5424, e.g. ${invalid[0].slice(0, 200)}`);
    const got = counted(lines.map((l) => { const m = SIEM_MESSAGE.exec(l); return `${m[1]}|${m[2]}`; }));
    // Creating the TCP integration was logged before the UDP one existed: that event cannot have gone over UDP.
    const notSentYet = protocol === 'udp' ? `INTEGRATION_CREATE|${ids.tcp}` : null;
    const wrong = [...new Set([...expected.keys(), ...got.keys()])].filter((k) => k !== notSentYet && (got.get(k) ?? 0) !== (expected.get(k) ?? 0));
    if (wrong.length) throw new Error(`SIEM ${protocol}: ${wrong.length} events arrived the wrong number of times, e.g. ${wrong.slice(0, 5).map((k) => `${k}: sent ${expected.get(k) ?? 0}, got ${got.get(k) ?? 0}`).join('; ')}`);
    const text = lines.join('\n');
    for (const secret of ['segmentra123!', 'Operator123!', 'Approver123!', 'admin123', 'PRIVATE KEY', '$2a$', '$2b$']) {
      if (text.includes(secret)) throw new Error(`SIEM ${protocol}: a message contains "${secret}"`);
    }
    log(`SIEM ${protocol}: ${lines.length} of ${total} events, each exactly once`);
  }

  log('SIEM: the receiver goes down; events are kept and delivered when it returns');
  await apiRequest('PUT', `/integrations/${ids.udp}`, { token: adminToken, body: { enabled: false } });
  await dockerCompose('stop', 'siem-receiver');
  await apiRequest('POST', '/tags', { token: adminToken, body: { name: `siem-outage-${Date.now()}` } });
  // An event stays claimed while the send is failing (TCP gives up after 5 seconds), then it is released for a retry.
  await delay(10000);
  const unsent = await auditQuery(`SELECT count(*) FROM audit_events WHERE siem_forwarded_at IS NULL`);
  if (unsent === '0') throw new Error('SIEM: an event counted as forwarded while the only collector was down');
  await dockerCompose('start', 'siem-receiver');
  for (let i = 0; i < 90 && (await auditQuery('SELECT count(*) FROM audit_events WHERE siem_forwarded_at IS NULL')) !== '0'; i += 1) await delay(1000);
  await delay(2000);
  if ((await auditQuery('SELECT count(*) FROM audit_events WHERE siem_forwarded_at IS NULL')) !== '0') throw new Error('SIEM: events from the outage were not delivered after the receiver returned');
  const newest = await auditQuery(`SELECT action || '|' || coalesce(entity_id::text, '') FROM audit_events ORDER BY timestamp DESC LIMIT 1`);
  const after = (await readSiem('tcp')).map((l) => SIEM_MESSAGE.exec(l)).filter(Boolean).map((m) => `${m[1]}|${m[2]}`);
  if (!after.includes(newest)) throw new Error(`SIEM: newest event ${newest} did not arrive after the outage`);
}

async function cleanup() {
  if (keepStack) {
    log('Leaving the integration stack running because --keep was passed');
    return;
  }

  log('Tearing down the integration stack');
  await dockerComposeAllowFailure('down', '-v', '--remove-orphans');
}

async function main() {
  try {
    await ensureDocker();
    await resetStack();
    await ensureSshKey();
    await pullBaseImage();
    await startInfrastructure();
    await waitForApi();

    const { adminToken, operatorToken, approverToken } = await prepareUsersAndSettings();
    const siemIds = await enableSiem(adminToken);
    const createdHosts = await createHosts(adminToken); // SSH target is admin-only
    const policies = await createPolicies(operatorToken, approverToken, createdHosts);

    await createGlobalCredential(adminToken, 'PASSWORD');
    await verifyFirstDeploymentReadiness(operatorToken, policies[2]);
    await seedForeignRules(policies);

    await runDeploymentRound('PASSWORD', adminToken, operatorToken, policies);
    await verifyIptablesState(policies);
    await verifyPingMatrix();

    await runDeploymentRound('KEY', adminToken, operatorToken, policies);
    await verifyIptablesState(policies);
    await verifyPingMatrix();
    await verifyCompliance(operatorToken, policies);
    await verifyDriftOnMissingJump(operatorToken, policies[0]);

    const debianPolicy = await createDebianHostAndPolicy(operatorToken, approverToken, adminToken);
    await runAnsibleRound(adminToken, operatorToken, debianPolicy);
    await verifyLearningSession(operatorToken, debianPolicy);
    await verifyLearningSession(operatorToken, debianPolicy, { rsyslogDropInDisabled: true });
    await verifyPolicyTestSession(operatorToken, debianPolicy);
    await verifyLogSources(operatorToken, policies, debianPolicy);
    await verifyManagedHostSkipsReadiness(operatorToken, policies[2]);
    await verifyScheduledReadiness(adminToken, operatorToken, approverToken);
    await verifySiem(adminToken, siemIds);

    log('Docker SSH integration test completed successfully');
  } finally {
    await cleanup();
  }
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
