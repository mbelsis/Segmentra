// Regression tests for the round-7 review findings in the compiler, the executor and the Ansible runner:
//   1. outbound DENY must not break IPv6 (ND / MLD / DHCPv6 client output baseline, MLD input) or Swarm (peer ports out)
//   2. Ansible runs verify host keys against the API's known_hosts and write newly accepted keys back
//   3. iptables jumps are re-asserted at position 1 on every apply / restore
//   4. iptables hosts with IPv6 but without ip6tables-restore fail instead of staying unfiltered
//   5. a cancel of the lockout revert whose result was lost is idempotent and truthful
//   6. covered CIDRs of a rule address list are collapsed (no overlapping anonymous nft sets)
// Build first (npm run build -w @segmentra/compiler && npm run build -w @segmentra/executor), then:
//   node --test tests/audit-r7-compiler-executor.test.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { compileHostPolicy } from '../packages/compiler/dist/index.js';
import {
  HOST_HAS_IPV6_SH,
  IP6TABLES_MISSING_EXIT,
  IP6TABLES_RESTORE_MISSING_MSG,
  REVERT_CANCEL_GONE_EXIT,
  SEGMENTRA_IPTABLES_SH,
  ansibleSshArgs,
  defaultLocalBundleDir,
  iptablesApplyScript,
  prepareAnsibleKnownHosts,
  revertCancelScript,
  revertCancelledFile,
  runAnsiblePlaybook,
  writeBackKnownHosts
} from '../packages/executor/dist/index.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'seg-r7-'));
const pb = read('infra/ansible-runner/playbooks/apply-firewall.yml');
const posix = process.platform !== 'win32';

const rule = (o = {}) => ({
  orderIndex: 10, direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports: '80', sourceType: 'CIDR',
  sourceValue: '10.0.0.0/24', logMode: 'NONE', usePolicyInterfaceScope: true, remote: { kind: 'CIDR' }, ...o
});
const outDenyAll = rule({ orderIndex: 20, direction: 'OUT', action: 'DENY', protocol: 'any', ports: null, sourceValue: 'any' });
const input = (backend, o = {}) => ({
  host: { id: '1', hostname: 'h1', mgmtIp: '10.0.0.5', sshPort: 22, firewallBackend: backend, interfaces: [] },
  policyInterfaceScope: { type: 'ALL_INTERFACES' }, rules: [rule(), outDenyAll], sets: {},
  baseline: { mgmtSshCidrs: ['10.0.0.0/24'] }, ...o
});
const lines = (t) => t.split('\n').map((l) => l.trim()).filter(Boolean);
function nftChain(text, chain) {
  const l = text.split('\n');
  const start = l.findIndex((x) => x.trim() === `chain ${chain} {`);
  assert.ok(start >= 0, `chain ${chain} missing`);
  const out = [];
  for (let i = start + 1; i < l.length && l[i].trim() !== '}'; i++) out.push(l[i].trim());
  return out;
}
const iptChain = (frag, chain) => lines(frag).filter((x) => x.startsWith(`-A ${chain} `));
const families = (c, be) => (be === 'ufw' ? [JSON.parse(c.text).ipv4, JSON.parse(c.text).ipv6] : [c.text, c.ip6tablesRules]);

// --- 1. IPv6 control traffic and Swarm peers on the output path ---------------------------------------------
test('1: nft accepts ND, MLD and DHCPv6-client output ahead of an OUT DENY (enforced and log-only), never logged', () => {
  for (const logOnlyMode of [false, true]) {
    const text = compileHostPolicy(input('nftables', { logOnlyMode })).text;
    const out = nftChain(text, 'output');
    const nd = out.indexOf('icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept comment "ipv6_nd"');
    const mld = out.indexOf('icmpv6 type { 130, 131, 132, 143 } accept comment "ipv6_mld"');
    const dhcp = out.indexOf('ip6 daddr { ff02::1:2, fe80::/10 } udp sport 546 udp dport 547 accept comment "dhcpv6_client"');
    assert.ok(nd > 1 && mld > nd && dhcp > mld, `baseline present (logOnly=${logOnlyMode})`);
    assert.ok(out.indexOf('ct state established,related accept') < nd);
    const firstUserRule = out.findIndex((l) => /\b(drop|FW-AUDIT: DENY)\b/.test(l));
    assert.ok(firstUserRule > dhcp, `the OUT rule comes after the baseline (logOnly=${logOnlyMode})`);
    for (const l of [out[nd], out[mld], out[dhcp]]) assert.ok(!l.includes('log '), 'never logged');
    // MLD also inbound, next to the existing ND accept
    const inp = nftChain(text, 'input');
    assert.equal(inp.indexOf('icmpv6 type { 130, 131, 132, 143 } accept comment "ipv6_mld"'),
      inp.findIndex((l) => l.includes('"ipv6_nd"')) + 1);
  }
});

test('1: iptables and UFW: SEGMENTRA-OUT of the IPv6 fragment accepts ND/MLD/DHCPv6 before the DENY; the IPv4 fragment is unchanged', () => {
  for (const be of ['iptables', 'ufw']) {
    const c = compileHostPolicy(input(be));
    const [v4, v6] = families(c, be);
    const allow = be === 'ufw' ? 'ACCEPT' : 'RETURN';
    const out6 = iptChain(v6, 'SEGMENTRA-OUT');
    const drop = out6.findIndex((l) => l.includes('segmentra:rule20') && l.endsWith('-j DROP'));
    assert.ok(drop > 0, be);
    for (const t of ['neighbour-solicitation', 'neighbour-advertisement', 'router-solicitation', 'router-advertisement', '130', '131', '132', '143']) {
      const i = out6.findIndex((l) => l.includes(`--icmpv6-type ${t} `) && l.endsWith(`-j ${allow}`));
      assert.ok(i > 1 && i < drop, `${be}: OUT icmpv6 ${t} before the DENY`);
    }
    for (const d of ['ff02::1:2', 'fe80::/10']) {
      assert.ok(out6.slice(0, drop).includes(`-A SEGMENTRA-OUT -d ${d} -p udp -m udp --sport 546 --dport 547 -m comment --comment "segmentra:dhcpv6_client" -j ${allow}`), `${be}: DHCPv6 to ${d}`);
    }
    for (const t of ['130', '131', '132', '143']) {
      assert.ok(iptChain(v6, 'SEGMENTRA-IN').includes(`-A SEGMENTRA-IN -p ipv6-icmp -m icmp6 --icmpv6-type ${t} -m comment --comment "segmentra:ipv6_mld" -j ${allow}`), `${be}: IN MLD ${t}`);
    }
    // IPv4: nothing IPv6-specific was added; OUT = loopback, established, the DENY, the final RETURN
    assert.ok(!/icmpv6|dhcpv6|ipv6_/.test(v4), `${be}: IPv4 fragment has no IPv6 baseline`);
    assert.deepEqual(iptChain(v4, 'SEGMENTRA-OUT').map((l) => /segmentra:([a-z0-9_]+)/.exec(l)[1]), ['loopback', 'established', 'rule20', 'default']);
  }
});

test('1: firewalld segmentra-out accepts ND, MLDv2 reports, MLD done / RS and DHCPv6 ahead of every OUT rule', () => {
  const pol = JSON.parse(compileHostPolicy(input('firewalld')).text).policies['segmentra-out'];
  const rules = [...pol.matchAll(/<rule [^>]*priority="(-?\d+)">(.*?)<\/rule>/g)].map((m) => ({ prio: Number(m[1]), body: m[2] }));
  const drops = rules.filter((r) => r.body.includes('<drop/>'));
  assert.ok(drops.length > 0);
  const minDrop = Math.min(...drops.map((r) => r.prio));
  const accepts = [
    '<icmp-type name="neighbour-solicitation"/><accept/>', '<icmp-type name="neighbour-advertisement"/><accept/>',
    '<icmp-type name="router-solicitation"/><accept/>', '<icmp-type name="router-advertisement"/><accept/>',
    '<destination address="ff02::16"/><protocol value="ipv6-icmp"/><accept/>',
    '<destination address="ff02::2"/><protocol value="ipv6-icmp"/><accept/>',
    '<destination address="ff02::1:2"/><port port="547" protocol="udp"/><accept/>',
    '<destination address="fe80::/10"/><port port="547" protocol="udp"/><accept/>'
  ];
  for (const a of accepts) {
    const r = rules.find((x) => x.body === a);
    assert.ok(r, `missing ${a}`);
    assert.ok(r.prio < minDrop, `${a} is evaluated before the DENY`);
  }
  assert.match(pol, /<rule family="ipv6" priority="-?\d+"><icmp-type name="neighbour-solicitation"\/>/);
});

test('1: Swarm peers are reachable on the cluster ports outbound despite an OUT DENY (nft, iptables, UFW)', () => {
  const swarm = { role: 'worker', peerCidrs: ['172.28.77.12', '172.28.77.13', 'fd00::12'], encryptedOverlay: true };
  const nftOut = nftChain(compileHostPolicy(input('nftables', { swarm })).text, 'output');
  const drop = nftOut.findIndex((l) => l.endsWith(' drop') || l === 'drop');
  for (const [m, label] of [['tcp dport 2377', 'swarm_out_manager'], ['tcp dport 7946', 'swarm_out_gossip_tcp'], ['udp dport 7946', 'swarm_out_gossip_udp'],
    ['udp dport 4789', 'swarm_out_vxlan'], ['meta l4proto esp', 'swarm_out_overlay_esp']]) {
    const v4 = nftOut.indexOf(`ip daddr { 172.28.77.12, 172.28.77.13 } ${m} accept comment "${label}"`);
    const v6 = nftOut.indexOf(`ip6 daddr fd00::12 ${m} accept comment "${label}"`);
    assert.ok(v4 >= 0 && v6 >= 0 && v4 < drop && v6 < drop, `nft ${label}`);
  }
  for (const be of ['iptables', 'ufw']) {
    const c = compileHostPolicy(input(be, { swarm }));
    const allow = be === 'ufw' ? 'ACCEPT' : 'RETURN';
    const [v4, v6] = families(c, be);
    for (const [frag, peer] of [[v4, '172.28.77.12'], [v4, '172.28.77.13'], [v6, 'fd00::12']]) {
      const out = iptChain(frag, 'SEGMENTRA-OUT');
      const dropAt = out.findIndex((l) => l.endsWith('-j DROP'));
      for (const m of [`-p tcp -d ${peer} --dport 2377`, `-p tcp -d ${peer} --dport 7946`, `-p udp -d ${peer} --dport 7946`, `-p udp -d ${peer} --dport 4789`, `-p esp -d ${peer}`]) {
        const i = out.findIndex((l) => l.startsWith(`-A SEGMENTRA-OUT ${m} `) && l.endsWith(`-j ${allow}`));
        assert.ok(i >= 0 && i < dropAt, `${be}: ${m}`);
      }
    }
    // a worker still opens no inbound 2377
    assert.ok(!/SEGMENTRA-IN .*--dport 2377/.test(v4), be);
  }
  // log-only: the peer traffic is attributed to its own label, never to the catch-all
  const lo = nftChain(compileHostPolicy(input('nftables', { swarm, logOnlyMode: true })).text, 'output');
  assert.ok(lo.some((l) => l.includes('log prefix "FW-AUDIT: ALLOW: swarm_out_vxlan: "')));
});

test('1: no Swarm -> no swarm_out rules; IPv4-only iptables output stays byte-identical for plain policies', () => {
  const plain = compileHostPolicy(input('iptables', { rules: [rule()] }));
  assert.ok(!plain.text.includes('swarm'));
  assert.deepEqual(iptChain(plain.text, 'SEGMENTRA-OUT'), [
    '-A SEGMENTRA-OUT -o lo -m comment --comment "segmentra:loopback" -j RETURN',
    '-A SEGMENTRA-OUT -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "segmentra:established" -j RETURN',
    '-A SEGMENTRA-OUT -m comment --comment "segmentra:default" -j RETURN'
  ]);
});

// --- 6. covered CIDRs -----------------------------------------------------------------------------------------
test('6: a CIDR covered by another of the same list is dropped (nft has no overlapping anonymous set, iptables one rule less)', () => {
  for (const src of ['10.0.0.0/8,10.1.0.0/16', '10.1.0.0/16,10.0.0.0/8', '10.0.0.0/8, 10.1.2.3, 10.200.0.0/24']) {
    const r = [rule({ sourceValue: src })];
    const nft = nftChain(compileHostPolicy(input('nftables', { rules: r })).text, 'input');
    assert.ok(nft.includes('ip saddr 10.0.0.0/8 tcp dport { 80 } accept'), src);
    assert.ok(!nft.some((l) => l.includes('10.1.0.0/16') || l.includes('10.1.2.3') || l.includes('10.200.')), src);
    const ipt = iptChain(compileHostPolicy(input('iptables', { rules: r })).text, 'SEGMENTRA-IN').filter((l) => l.includes('segmentra:rule10'));
    assert.deepEqual(ipt, ['-A SEGMENTRA-IN -p tcp -s 10.0.0.0/8 --dport 80 -m comment --comment "segmentra:rule10" -j RETURN'], src);
  }
  // per family; unrelated networks are kept in their input order; the same host with and without /32 counts once
  const mixed = nftChain(compileHostPolicy(input('nftables', { rules: [rule({ sourceValue: '192.168.0.0/16,fd00::/8,10.0.0.0/8,fd00:1::/32,192.168.5.0/24' })] })).text, 'input');
  assert.ok(mixed.includes('ip saddr { 192.168.0.0/16, 10.0.0.0/8 } tcp dport { 80 } accept'));
  assert.ok(mixed.includes('ip6 saddr fd00::/8 tcp dport { 80 } accept'));
  const same = iptChain(compileHostPolicy(input('iptables', { rules: [rule({ sourceValue: '10.9.9.9,10.9.9.9/32' })] })).text, 'SEGMENTRA-IN').filter((l) => l.includes('rule10'));
  assert.equal(same.length, 1);
  // FORWARD destinations and Swarm peers too
  const fwd = rule({ orderIndex: 30, direction: 'FORWARD', sourceValue: '10.20.0.0/16', destinationType: 'CIDR', destinationValue: '192.168.50.0/24,192.168.50.7', destination: { kind: 'CIDR' } });
  const f = nftChain(compileHostPolicy(input('nftables', { rules: [fwd] })).text, 'forward');
  assert.ok(f.includes('ip saddr 10.20.0.0/16 ip daddr 192.168.50.0/24 tcp dport { 80 } accept'));
  const sw = nftChain(compileHostPolicy(input('nftables', { swarm: { role: 'manager', peerCidrs: ['172.28.0.0/16', '172.28.77.12'] } })).text, 'input');
  assert.ok(sw.includes('ip saddr 172.28.0.0/16 tcp dport 2377 accept comment "swarm_manager"'));
});

// --- 3. jump position re-asserted ------------------------------------------------------------------------------
/** Fake iptables / iptables-restore keeping each chain's rules in a file (enough for the apply / restore paths). */
function fakeIptables(dir) {
  const st = path.join(dir, 'state');
  fs.mkdirSync(st);
  fs.writeFileSync(path.join(dir, 'iptables'), `#!/bin/sh
d=${JSON.stringify(st)}
op=$1; ch=$2; shift 2
f="$d/$ch"
case "$op" in
  -S) [ -f "$f" ] || exit 1
      case "$ch" in INPUT|OUTPUT|FORWARD) echo "-P $ch ACCEPT" ;; *) echo "-N $ch" ;; esac; cat "$f"; exit 0 ;;
  -C) [ -f "$f" ] && grep -qxF -- "-A $ch $*" "$f"; exit $? ;;
  -D) [ -f "$f" ] || exit 1
      if [ $# = 1 ]; then n=$1; else n=$(grep -nxF -- "-A $ch $*" "$f" | head -n 1 | cut -d: -f1); [ -n "$n" ] || exit 1; fi
      awk -v n="$n" 'NR != n' "$f" > "$f.n" && mv "$f.n" "$f"; exit 0 ;;
  -I) n=$1; shift; { [ -f "$f" ] && head -n $((n - 1)) "$f"; echo "-A $ch $*"; [ -f "$f" ] && tail -n +$n "$f"; } > "$f.n"; mv "$f.n" "$f"; exit 0 ;;
  -N|-F) : > "$f" ;;
  -X) rm -f "$f" ;;
esac
exit 0
`, { mode: 0o755 });
  fs.writeFileSync(path.join(dir, 'iptables-restore'), `#!/bin/sh
d=${JSON.stringify(st)}
[ "$1" = --noflush ] || exit 2
cat > "$d/.in"; cat "$d/.in" >> "$d/.restore-log"
while IFS= read -r l; do
  case "$l" in
    :*) c=\${l#:}; c=\${c%% *}; : > "$d/$c" ;;
    "-A "*) c=$(echo "$l" | cut -d' ' -f2); echo "$l" >> "$d/$c" ;;
    "-I "*) c=$(echo "$l" | cut -d' ' -f2); r=$(echo "$l" | cut -d' ' -f4-); f="$d/$c"
            { echo "-A $c $r"; [ -f "$f" ] && cat "$f"; } > "$f.n"; mv "$f.n" "$f" ;;
  esac
done < "$d/.in"
exit 0
`, { mode: 0o755 });
  return st;
}

test('3: apply re-inserts a jump that is present but not first, atomically, and leaves exactly one copy at position 1', { skip: !posix }, () => {
  const dir = tmp();
  const st = fakeIptables(dir);
  fs.writeFileSync(path.join(st, 'INPUT'), '-A INPUT -j f2b-sshd\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -j SEGMENTRA-IN\n');
  fs.writeFileSync(path.join(st, 'OUTPUT'), '-A OUTPUT -j SEGMENTRA-OUT\n-A OUTPUT -j other\n');
  fs.writeFileSync(path.join(st, 'FORWARD'), '');
  const pol = path.join(dir, 'pol');
  fs.writeFileSync(pol, '*filter\n:SEGMENTRA-IN - [0:0]\n:SEGMENTRA-OUT - [0:0]\n-A SEGMENTRA-IN -j RETURN\n-A SEGMENTRA-OUT -j RETURN\nCOMMIT\n');
  fs.writeFileSync(path.join(dir, 's.sh'), SEGMENTRA_IPTABLES_SH);
  const env = { ...process.env, PATH: `${dir}:${process.env.PATH}` };
  const run = () => spawnSync('/bin/sh', [path.join(dir, 's.sh'), 'apply', 'iptables', pol], { env, encoding: 'utf8' });
  let r = run();
  assert.equal(r.status, 0, r.stderr + r.stdout);
  assert.deepEqual(fs.readFileSync(path.join(st, 'INPUT'), 'utf8').trim().split('\n'),
    ['-A INPUT -j SEGMENTRA-IN', '-A INPUT -j f2b-sshd', '-A INPUT -p tcp --dport 22 -j ACCEPT']);
  assert.deepEqual(fs.readFileSync(path.join(st, 'OUTPUT'), 'utf8').trim().split('\n'), ['-A OUTPUT -j SEGMENTRA-OUT', '-A OUTPUT -j other']);
  const log = fs.readFileSync(path.join(st, '.restore-log'), 'utf8');
  // inserted in the same restore transaction as the chain contents; the jump that already was first is left alone
  assert.match(log, /-A SEGMENTRA-OUT -j RETURN\n-I INPUT 1 -j SEGMENTRA-IN\nCOMMIT/);
  assert.ok(!log.includes('-I OUTPUT'));
  // idempotent: a second apply inserts nothing
  fs.rmSync(path.join(st, '.restore-log'));
  r = run();
  assert.equal(r.status, 0, r.stderr);
  assert.ok(!fs.readFileSync(path.join(st, '.restore-log'), 'utf8').includes('-I '));
  assert.equal(fs.readFileSync(path.join(st, 'INPUT'), 'utf8').split('\n').filter((l) => l === '-A INPUT -j SEGMENTRA-IN').length, 1);
});

test('3: restore and the DOCKER-USER jump use the same position check; Ansible copy is byte-identical', () => {
  assert.ok(!/\$(ipt|xt) -C (INPUT|OUTPUT|FORWARD) -j \$(IN|OUT|FWD) 2>\/dev\/null; then echo "-I/.test(SEGMENTRA_IPTABLES_SH), 'no "insert only if missing" left');
  for (const [c, t] of [['INPUT', 'IN'], ['OUTPUT', 'OUT'], ['FORWARD', 'FWD']]) {
    assert.equal((SEGMENTRA_IPTABLES_SH.match(new RegExp(`! jump_first ${c} \\$${t}; then echo "-I ${c} 1 -j \\$${t}"; fi`, 'g')) ?? []).length, 2, `${c}: apply + restore`);
  }
  assert.match(SEGMENTRA_IPTABLES_SH, /if ! jump_first \$DU \$FWD; then \$xt -I \$DU 1 -j \$FWD \|\| return 1; fi/);
  assert.equal(read('infra/ansible-runner/playbooks/files/segmentra-iptables.sh'), SEGMENTRA_IPTABLES_SH);
});

// --- 4. ip6tables-restore missing -------------------------------------------------------------------------------
test('4: without ip6tables-restore an IPv6 host fails the apply; a host without IPv6 only gets a warning', { skip: !posix }, () => {
  const s = iptablesApplyScript();
  assert.ok(s.includes(`elif ${HOST_HAS_IPV6_SH}; then echo 'Error: ${IP6TABLES_RESTORE_MISSING_MSG}' >&2; exit ${IP6TABLES_MISSING_EXIT}`));
  assert.match(s, /else echo "warning: ip6tables-restore not found; the host has no IPv6 address, IPv6 rules not applied" >&2; fi/);
  assert.equal(IP6TABLES_RESTORE_MISSING_MSG, 'ip6tables-restore not found: IPv6 would stay unfiltered');
  // the IPv6 detection: any non-loopback address counts, loopback only / no file does not
  const dir = tmp();
  const probe = (content) => {
    const f = path.join(dir, `if_inet6-${Math.random()}`);
    if (content !== null) fs.writeFileSync(f, content);
    return spawnSync('/bin/sh', ['-c', HOST_HAS_IPV6_SH.replace('/proc/net/if_inet6', f)]).status;
  };
  assert.equal(probe('fe800000000000000000000000000001 02 40 20 80     eth0\n00000000000000000000000000000001 01 80 10 80       lo\n'), 0);
  assert.notEqual(probe('00000000000000000000000000000001 01 80 10 80       lo\n'), 0);
  assert.notEqual(probe(''), 0);
  assert.notEqual(probe(null), 0);
  // SSH executor refuses before changing anything; Ansible fails the host in the prepare play (and in the apply play,
  // where the rescue rolls back) - never with a fail: task in the serial play
  const src = read('packages/executor/src/run-ssh.ts');
  assert.match(src, /Step 2a: iptables \+ IPv6 policy without ip6tables-restore/);
  assert.match(src, /IP6TABLES_RESTORE_MISSING_MSG\} \(the host has IPv6 addresses; install ip6tables, or disable IPv6 on the host\); nothing was changed/);
  const plays = pb.split(/^- name: /m);
  assert.match(plays[1], /- name: Fail when IPv6 would stay unfiltered\n\s+when: ip6_will_apply and \(ip6_missing_detect\.stdout \| default\('present'\)\) == 'missing'\n\s+fail:/);
  assert.match(plays[2], /register: ip6_detect\n\s+changed_when: false\n(\s+#.*\n)*\s+failed_when: ip6_detect\.stdout == 'missing'/);
  assert.ok(pb.includes(HOST_HAS_IPV6_SH), 'same IPv6 detection text in the playbook');
});

// --- 5. idempotent, truthful revert cancel ----------------------------------------------------------------------
/** Run `script(marker)` with a fake `systemctl` first in PATH (units: unit -> is-active state). */
function withFakeSystemctl(script, { units = {}, stopFails = false, pre = '' } = {}) {
  const dir = tmp();
  const state = path.join(dir, 'state');
  fs.writeFileSync(state, Object.entries(units).map(([u, s]) => `${u} ${s}`).join('\n') + '\n');
  fs.writeFileSync(path.join(dir, 'systemctl'), [
    '#!/bin/sh',
    `state=${JSON.stringify(state)}`,
    'cmd=$1; shift; [ "$1" = --quiet ] && { q=1; shift; }',
    'u=$1',
    'cur=$(awk -v u="$u" \'$1==u{print $2}\' "$state")',
    'case "$cmd" in',
    `  stop) ${stopFails ? 'exit 5' : 'grep -v "^$u " "$state" > "$state.n"; mv "$state.n" "$state"; exit 0'} ;;`,
    '  is-active) s=${cur:-inactive}; [ -z "$q" ] && echo "$s"; [ "$s" = active ] || [ "$s" = activating ]; exit $? ;;',
    '  *) exit 0 ;;',
    'esac',
    ''
  ].join('\n'), { mode: 0o755 });
  const marker = path.join(dir, 'marker');
  const env = { ...process.env, PATH: `${dir}:${process.env.PATH}` };
  const run = () => spawnSync('/bin/sh', ['-c', `${pre ? pre.replaceAll('$M', marker) + '; ' : ''}${script(marker)}`], { env, encoding: 'utf8' });
  return { run, marker, dir };
}

test('5: systemd: a retry after a cancel whose result was lost reports cancelled (0), not failed', { skip: !posix }, () => {
  const f = withFakeSystemctl((m) => revertCancelScript('systemd:seg-u', m), { units: { 'seg-u.timer': 'active' } });
  assert.equal(f.run().status, 0, 'first cancel');
  assert.ok(fs.existsSync(revertCancelledFile(f.marker)), 'cancelled marker written');
  // the answer was lost; the timer is gone now and no revert marker exists
  assert.equal(f.run().status, 0, 'retry is idempotent');
  // the revert's own marker always wins: it fired
  fs.writeFileSync(f.marker, '');
  assert.equal(f.run().status, 9);
});

test('5: systemd: the cancelled marker is written BEFORE the timer is stopped; without it a gone timer is no success', { skip: !posix }, () => {
  const s = revertCancelScript('systemd:seg-u', '/m');
  assert.ok(s.indexOf("touch '/m.cancelled' || exit 1") < s.indexOf("systemctl stop 'seg-u.timer'"));
  // timer gone, never cancelled by us, revert never fired -> not "cancelled": lost (10), also on a retry
  // (review 2026-12, 07-3: was 1, and the retry then answered 0 because the first attempt had written the marker)
  const lost = withFakeSystemctl((m) => revertCancelScript('systemd:seg-u', m), { stopFails: true });
  assert.equal(lost.run().status, REVERT_CANCEL_GONE_EXIT);
  assert.equal(lost.run().status, REVERT_CANCEL_GONE_EXIT);
  assert.ok(!fs.existsSync(revertCancelledFile(lost.marker)));
  // a pending timer whose stop fails is a failed cancel
  assert.equal(withFakeSystemctl((m) => revertCancelScript('systemd:seg-u', m), { units: { 'seg-u.timer': 'active' }, stopFails: true }).run().status, 1);
  // cancelled marker present but the timer is still pending (an earlier stop failed): stop again
  const f = withFakeSystemctl((m) => revertCancelScript('systemd:seg-u', m), { units: { 'seg-u.timer': 'active' }, pre: 'touch $M.cancelled' });
  assert.equal(f.run().status, 0);
  // cancelled marker present and the revert's .service is running: it fired, never "cancelled"
  const g = withFakeSystemctl((m) => revertCancelScript('systemd:seg-u', m), { units: { 'seg-u.service': 'active' }, pre: 'touch $M.cancelled' });
  assert.equal(g.run().status, 9);
});

test('5: watchdog: retry after a lost cancel -> 0; a vanished watchdog that never fired is 10 (lost), not "fired" (9)', { skip: !posix }, () => {
  const sh = (s) => spawnSync('/bin/sh', ['-c', s], { encoding: 'utf8' });
  const dir = tmp();
  const marker = path.join(dir, 'marker');
  // (audit r8: the fake watchdog names the revert script, as the real one does)
  const pid = sh(`nohup sh -c 'sleep 30; /bin/sh ${marker}.sh' >/dev/null 2>&1 </dev/null & echo $!`).stdout.trim();
  assert.equal(sh(revertCancelScript(`pid:${pid}`, marker)).status, 0);
  assert.equal(sh(revertCancelScript(`pid:${pid}`, marker)).status, 0, 'retry: watchdog gone + cancelled marker = cancelled');
  const marker2 = path.join(dir, 'marker2');
  const pid2 = sh('nohup sh -c "sleep 0" >/dev/null 2>&1 </dev/null & echo $!').stdout.trim();
  spawnSync('sleep', ['0.5']);
  assert.equal(sh(revertCancelScript(`pid:${pid2}`, marker2)).status, REVERT_CANCEL_GONE_EXIT);
  fs.writeFileSync(marker2, '');
  assert.equal(sh(revertCancelScript(`pid:${pid2}`, marker2)).status, 9, 'its own marker shows it fired');
});

test('5: run-ssh / Ansible only claim "fired" from the revert\'s own state; the Ansible cancel mirrors the script', () => {
  const src = read('packages/executor/src/run-ssh.ts');
  assert.match(src, /!\[0, 9, REVERT_CANCEL_GONE_EXIT\]\.includes\(cancelResult\.exitCode\)/);
  assert.match(src, /state === 'done' \? revertFiredMsg/);
  assert.match(src, /: `The automatic revert could not be cancelled because it started firing; \$\{describeRevertState\(state, backupPath\)\}`/);
  assert.match(src, /was lost before it could be cancelled \(it never fired/);
  assert.match(pb, /mc: "\{\{ \(seg_revert_marker ~ '\.cancelled'\) \| quote \}\}"/);
  const cancel = pb.slice(pb.indexOf('seg_revert_cancel_sh: |-'), pb.indexOf('seg_revert_status_sh: |-'));
  assert.ok(cancel.indexOf('touch {{ mc }} || exit 1') < cancel.indexOf('systemctl stop {{ tmr }}'));
  assert.equal((cancel.match(/touch \{\{ mc \}\} \|\| exit 1/g) ?? []).length, 2, 'systemd + watchdog');
  assert.match(cancel, /if \[ -e \{\{ mc \}\} \]; then rm -f \{\{ \(seg_revert_marker ~ '\.sh'\) \| quote \}\}; exit 0; fi\n\s+exit 10/);
  assert.match(pb, /until: seg_revert_cancel\.rc in \[0, 9, 10\]/);
});

// --- 2. Ansible host keys -----------------------------------------------------------------------------------------
test('2: Ansible runs get a 0600 copy of the API known_hosts, and newly accepted keys are written back', { skip: !posix }, async () => {
  const dir = tmp();
  const apiKh = path.join(dir, 'api', 'known_hosts');
  fs.mkdirSync(path.dirname(apiKh));
  fs.writeFileSync(apiKh, 'h1 ssh-ed25519 AAAAone\n', { mode: 0o600 });
  const bundle = path.join(dir, 'bundles', 'dep-1');
  fs.mkdirSync(bundle, { recursive: true });
  // fake docker: records its argv and ANSIBLE_SSH_ARGS, and "accepts" a new host key into the bundle copy like ssh would
  const log = path.join(dir, 'docker.log');
  fs.writeFileSync(path.join(dir, 'docker'), `#!/bin/sh
printf '%s\\n' "$*" > ${JSON.stringify(log)}
printf 'SSH_ARGS=%s\\n' "$ANSIBLE_SSH_ARGS" >> ${JSON.stringify(log)}
ls -l ${JSON.stringify(path.join(bundle, 'known_hosts'))} >> ${JSON.stringify(log)}
cat ${JSON.stringify(path.join(bundle, 'known_hosts'))} >> ${JSON.stringify(log)}
echo 'h2 ssh-ed25519 AAAAtwo' >> ${JSON.stringify(path.join(bundle, 'known_hosts'))}
exit 0
`, { mode: 0o755 });
  const oldPath = process.env.PATH;
  process.env.PATH = `${dir}:${oldPath}`;
  let r;
  try {
    r = await runAnsiblePlaybook({ runnerContainer: 'runner', inventoryPath: '/bundles/dep-1/inventory.ini', playbookPath: '/runner/playbooks/apply-firewall.yml', bundleDir: bundle, knownHostsPath: apiKh });
  } finally {
    process.env.PATH = oldPath;
  }
  assert.equal(r.exitCode, 0);
  assert.equal(r.knownHostsAdded, 1);
  const l = fs.readFileSync(log, 'utf8');
  assert.match(l, /^exec -e ANSIBLE_SSH_ARGS runner timeout /m, 'the value travels through the environment');
  assert.match(l, /SSH_ARGS=.*-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=\/bundles\/dep-1\/known_hosts$/m);
  assert.match(l, /^-rw-------/m, 'copy is 0600');
  assert.match(l, /h1 ssh-ed25519 AAAAone/, 'the runner saw the pinned key');
  assert.equal(fs.readFileSync(apiKh, 'utf8'), 'h1 ssh-ed25519 AAAAone\nh2 ssh-ed25519 AAAAtwo\n');
  assert.ok(!fs.existsSync(path.join(bundle, 'known_hosts')), 'copy removed after the run');
});

test('2: write-back never duplicates keys and keeps 0600; helpers validate paths', { skip: !posix }, () => {
  const dir = tmp();
  const apiKh = path.join(dir, 'kh', 'known_hosts'); // does not exist yet
  const bundle = path.join(dir, 'b');
  fs.mkdirSync(bundle);
  const prep = prepareAnsibleKnownHosts(bundle, apiKh);
  assert.equal(fs.statSync(prep.file).mode & 0o777, 0o600);
  fs.appendFileSync(prep.file, 'h3 ssh-rsa AAAAthree\nh3 ssh-rsa AAAAthree\n');
  assert.equal(writeBackKnownHosts(prep), 1);
  assert.equal(fs.statSync(apiKh).mode & 0o777, 0o600);
  assert.equal(fs.readFileSync(apiKh, 'utf8'), 'h3 ssh-rsa AAAAthree\n');
  // a key the SSH executor added meanwhile is not appended again
  const prep2 = prepareAnsibleKnownHosts(bundle, apiKh);
  fs.appendFileSync(apiKh, 'h4 ssh-ed25519 AAAAfour\n');
  fs.appendFileSync(prep2.file, 'h4 ssh-ed25519 AAAAfour\n');
  assert.equal(writeBackKnownHosts(prep2), 0);
  assert.equal(fs.readFileSync(apiKh, 'utf8').split('\n').filter((x) => x.startsWith('h4 ')).length, 1);
  assert.throws(() => ansibleSshArgs('/bundles/x/../known_hosts'), /Unsafe/);
  assert.throws(() => ansibleSshArgs('/bundles/x y/known_hosts'), /Unsafe/);
  assert.equal(defaultLocalBundleDir('/somewhere/else.ini'), undefined);
  assert.ok(defaultLocalBundleDir('/bundles/0b9d1c4e-1111-2222-3333-444455556666/inventory.ini').endsWith(path.join('', '0b9d1c4e-1111-2222-3333-444455556666')));
});
