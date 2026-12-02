// Regression tests for the round-6 audit findings in the compiler (report-D: D-01 .. D-09, G-01 compiler part).
// Build first (npm run build:self -w @segmentra/compiler), then:
//   node --test tests/audit-r6-compiler.test.mjs
// The kernel behaviour (rulesets loaded into nft / iptables-restore in a privileged Debian 12 container, probes from
// network namespaces) was verified separately; these tests pin the generated text.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { IPT_LOG_ONLY_MARKER, NFT_LOG_ONLY_MARKER_CHAIN, compileHostPolicy } from '../packages/compiler/dist/index.js';

const rule = (o = {}) => ({
  orderIndex: 10, direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports: '80', sourceType: 'CIDR',
  sourceValue: 'any', logMode: 'NONE', comment: null, usePolicyInterfaceScope: true, remote: { kind: 'CIDR' }, ...o
});
const input = (backend, o = {}) => ({
  host: { id: '1', hostname: 'n1', mgmtIp: '10.0.0.5', sshPort: 22, firewallBackend: backend, interfaces: [] },
  policyInterfaceScope: { type: 'ALL_INTERFACES' }, rules: [rule()], sets: {}, baseline: { mgmtSshCidrs: ['10.0.0.0/24'] }, ...o
});
const lines = (t) => t.split('\n').map((l) => l.trim()).filter(Boolean);
/** Lines of one nft chain. */
const nftChain = (text, name) => {
  const all = text.split('\n');
  const start = all.findIndex((l) => l.trim() === `chain ${name} {`);
  assert.ok(start >= 0, `chain ${name} missing`);
  const out = [];
  for (let i = start + 1; i < all.length && all[i].trim() !== '}'; i++) out.push(all[i].trim());
  return out;
};
const iptChain = (text, chain) => lines(text).filter((l) => l.startsWith(`-A ${chain} `));

// --- D-01 ---
test('D-01: published ports never use an anonymous set on ct original proto-dst (one rule per port / range)', () => {
  const out = compileHostPolicy(input('nftables', { dockerPublishedPorts: true, rules: [rule({ ports: '80,443,1000-2000', logMode: 'LOG' })] })).text;
  const pub = nftChain(out, 'published_ports').filter((l) => l.includes('proto-dst'));
  for (const l of pub) assert.match(l, /ct original proto-dst \{ \d+(-\d+)? \} /, l);
  const verdicts = pub.filter((l) => / accept /.test(l));
  assert.deepEqual(verdicts.map((l) => /proto-dst \{ (\S+) \}/.exec(l)[1]), ['80', '443', '1000-2000']);
  assert.equal(pub.filter((l) => l.includes('log prefix')).length, 3, 'per-rule logging follows every split rule');
  // Ordinary dport matches keep their set (nft lists those correctly).
  assert.ok(nftChain(out, 'input').some((l) => l.startsWith('tcp dport { 80, 443, 1000-2000 } ')));
});

test('D-01: a single published port keeps the existing text (no hash change for single-port rules)', () => {
  const out = compileHostPolicy(input('nftables', { dockerPublishedPorts: true, rules: [rule({ ports: '8080', comment: 'x' })] })).text;
  assert.ok(out.includes('ct status dnat meta l4proto tcp ct original proto-dst { 8080 } accept comment "published rule10 x"'));
});

// --- D-02 ---
test('D-02: DHCPv6 client replies are allowed in the baseline of every backend (IPv6 only)', () => {
  const nft = nftChain(compileHostPolicy(input('nftables')).text, 'input');
  assert.ok(nft.includes('ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept comment "dhcpv6_client"'));
  for (const be of ['iptables', 'ufw']) {
    const c = compileHostPolicy(input(be));
    const v4 = be === 'ufw' ? JSON.parse(c.text).ipv4 : c.text;
    const v6 = be === 'ufw' ? JSON.parse(c.text).ipv6 : c.ip6tablesRules;
    const allow = be === 'ufw' ? 'ACCEPT' : 'RETURN';
    assert.ok(iptChain(v6, 'SEGMENTRA-IN').includes(`-A SEGMENTRA-IN -s fe80::/10 -p udp -m udp --sport 547 --dport 546 -m comment --comment "segmentra:dhcpv6_client" -j ${allow}`), be);
    assert.ok(!v4.includes('dhcpv6'), `${be}: IPv4 fragment has no DHCPv6 rule`);
    // ahead of the user rules and of the final DROP
    const in6 = iptChain(v6, 'SEGMENTRA-IN');
    assert.ok(in6.findIndex((l) => l.includes('dhcpv6_client')) < in6.findIndex((l) => l.includes('segmentra:rule10')));
  }
  const fw = JSON.parse(compileHostPolicy(input('firewalld')).text).policies['segmentra-in'];
  assert.match(fw, /<rule family="ipv6" priority="-?\d+"><source address="fe80::\/10"\/><port port="546" protocol="udp"\/><accept\/><\/rule>/);
});

// --- D-03 ---
test('D-03: enforced output path accepts loopback and replies before any OUT/BOTH rule (nft, iptables, UFW)', () => {
  const rules = [rule(), rule({ orderIndex: 20, direction: 'OUT', action: 'DENY', protocol: 'any', ports: null, sourceValue: '10.9.1.0/24' })];
  const nftOut = nftChain(compileHostPolicy(input('nftables', { rules })).text, 'output');
  assert.deepEqual(nftOut.slice(1, 3), ['oif "lo" accept', 'ct state established,related accept']);
  // Round 7: the IPv6 ND / MLD / DHCPv6-client output baseline (indexes 3-5) also precedes every OUT rule.
  assert.equal(nftOut[6], 'ip daddr 10.9.1.0/24 drop');
  for (const be of ['iptables', 'ufw']) {
    const c = compileHostPolicy(input(be, { rules }));
    const allow = be === 'ufw' ? 'ACCEPT' : 'RETURN';
    for (const frag of be === 'ufw' ? [JSON.parse(c.text).ipv4, JSON.parse(c.text).ipv6] : [c.text, c.ip6tablesRules]) {
      const out = iptChain(frag, 'SEGMENTRA-OUT');
      assert.equal(out[0], `-A SEGMENTRA-OUT -o lo -m comment --comment "segmentra:loopback" -j ${allow}`);
      assert.equal(out[1], `-A SEGMENTRA-OUT -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "segmentra:established" -j ${allow}`);
      if (frag.includes('10.9.1.0/24')) assert.ok(out.findIndex((l) => l.includes('-j DROP')) > 1, 'IPv4: the DENY comes after them');
    }
  }
});

// --- D-04 / G-01 ---
test('D-04: log-only logs only the first packet of new connections, rate limited, never loopback or established', () => {
  const o = {
    logOnlyMode: true,
    swarm: { role: 'manager', peerCidrs: ['10.0.0.7'] },
    protectedDestinations: ['192.168.50.10'],
    rules: [rule({ ports: '80,443', comment: 'web' }), rule({ orderIndex: 20, direction: 'BOTH', action: 'DENY', protocol: 'any', ports: null, sourceValue: '10.9.1.3' }),
      rule({ orderIndex: 30, direction: 'FORWARD', ports: '502', sourceValue: '10.20.0.0/16', destinationType: 'CIDR', destinationValue: '192.168.50.0/24', destination: { kind: 'CIDR' } })]
  };
  const nft = compileHostPolicy(input('nftables', o)).text;
  const logLines = lines(nft).filter((l) => l.includes('log prefix'));
  assert.ok(logLines.length >= 8);
  for (const l of logLines) assert.match(l, /ct state new limit rate 100\/second burst 500 packets log prefix "FW-AUDIT: /, l);
  const input_ = nftChain(nft, 'input');
  assert.ok(input_.includes('iif "lo" accept') && input_.includes('ct state established,related accept'));
  assert.ok(!nft.includes('ALLOW: loopback') && !nft.includes('ALLOW: established'));
  // every logging rule is followed by a plain accept of the same match (packets over the limit stay attributed)
  for (const chain of ['input', 'output', 'forward']) {
    const c = nftChain(nft, chain);
    c.forEach((l, i) => {
      if (!l.includes('log prefix') || l.includes('catch-all')) return;
      const match = l.slice(0, l.indexOf(' ct state new'));
      const comment = (/ (comment "[^"]*")$/.exec(l) ?? [, ''])[1];
      assert.equal(c[i + 1], [match, 'accept', comment].filter(Boolean).join(' '), `${chain}: ${l}`);
    });
  }
  // the parser's prefixes are unchanged
  assert.ok(nft.includes('log prefix "FW-AUDIT: ALLOW: catch-all: " accept'));
  assert.ok(nft.includes('log prefix "FW-AUDIT: ALLOW web: " accept'));
  assert.ok(nft.includes('log prefix "FW-AUDIT: DENY rule: " accept'));
  assert.ok(nft.includes('log prefix "FW-AUDIT: ALLOW: mgmt_ssh: " accept'));
  assert.ok(nft.includes('log prefix "FW-AUDIT: DENY: protected-default: " accept'));

  const ipt = compileHostPolicy(input('iptables', o));
  for (const frag of [ipt.text, ipt.ip6tablesRules]) {
    const logs = lines(frag).filter((l) => l.includes('-j LOG'));
    assert.ok(logs.length >= 3);
    for (const l of logs) assert.match(l, /-m conntrack --ctstate NEW -m limit --limit 100\/sec --limit-burst 500 -j LOG --log-prefix "FW-AUDIT: /, l);
    assert.ok(!frag.includes('ALLOW: loopback') && !frag.includes('ALLOW: established'));
  }
});

test('D-04: enforced rulesets are not affected by the log-only limits', () => {
  const c = compileHostPolicy(input('nftables', { rules: [rule({ logMode: 'LOG' })] })).text;
  assert.ok(!c.includes('burst 500') && !c.includes('ct state new'));
  assert.ok(c.includes('ip saddr 10.0.0.0/24 tcp dport 22 accept comment "mgmt_ssh"'));
  assert.ok(lines(c).includes('tcp dport { 80 } log prefix "SEGMENTRA: ALLOW rule: "'), 'per-rule logging unchanged');
});

// --- D-05 ---
test('D-05: "$" never reaches nft (it starts a variable reference inside a quoted string)', () => {
  for (const be of ['nftables', 'iptables', 'firewalld']) {
    const c = compileHostPolicy(input(be, { rules: [rule({ comment: 'pay $b ${x} end', logMode: 'LOG' })] }));
    assert.ok(!c.text.includes('$'), be);
  }
  const lo = compileHostPolicy(input('nftables', { logOnlyMode: true, rules: [rule({ comment: 'a$b' })] })).text;
  assert.ok(lo.includes('log prefix "FW-AUDIT: ALLOW a b: "'));
});

// --- D-08 ---
test('D-08: log-only rulesets carry a compiler-controlled marker that rule text cannot produce', () => {
  assert.equal(NFT_LOG_ONLY_MARKER_CHAIN, 'log_only_mode');
  const comment = 'FW-AUDIT: ALLOW: catch-all';
  const enforced = compileHostPolicy(input('nftables', { rules: [rule({ comment })] })).text;
  const logOnly = compileHostPolicy(input('nftables', { logOnlyMode: true })).text;
  assert.ok(!enforced.includes('chain log_only_mode'));
  assert.ok(logOnly.includes('  chain log_only_mode {\n  }\n}'));
  const ie = compileHostPolicy(input('iptables', { rules: [rule({ comment })] }));
  const il = compileHostPolicy(input('iptables', { logOnlyMode: true }));
  const marker = `-A SEGMENTRA-IN -m comment --comment "${IPT_LOG_ONLY_MARKER}"`;
  for (const f of [ie.text, ie.ip6tablesRules]) assert.ok(!lines(f).includes(marker));
  for (const f of [il.text, il.ip6tablesRules]) assert.equal(iptChain(f, 'SEGMENTRA-IN')[0], marker);
  // A rule comment always follows "segmentra:rule<n> ", so it can never form the exact marker line.
  assert.ok(lines(ie.text).every((l) => !/^-A SEGMENTRA-IN -m comment --comment "?segmentra:log_only_mode"?$/.test(l)));
});

// --- D-09 ---
test('D-09: rules sharing an orderIndex compile the same way whatever the input order (id, then position)', () => {
  const allow = rule({ id: 'b-allow', orderIndex: 5, sourceValue: '10.9.1.3' });
  const deny = rule({ id: 'a-deny', orderIndex: 5, action: 'DENY', sourceValue: '10.9.1.3' });
  for (const be of ['nftables', 'iptables', 'firewalld', 'ufw']) {
    const x = compileHostPolicy(input(be, { rules: [allow, deny] }));
    const y = compileHostPolicy(input(be, { rules: [deny, allow] }));
    assert.equal(x.sha256, y.sha256, be);
  }
  // the id decides: "a-deny" sorts first, so the DENY wins in both orders
  const nft = nftChain(compileHostPolicy(input('nftables', { rules: [allow, deny] })).text, 'input');
  assert.ok(nft.findIndex((l) => l.endsWith(' drop')) < nft.findIndex((l) => l.startsWith('ip saddr 10.9.1.3 tcp dport { 80 } accept')));
  // without ids the input position decides (stable sort)
  const p1 = nftChain(compileHostPolicy(input('nftables', { rules: [{ ...allow, id: undefined }, { ...deny, id: undefined }] })).text, 'input');
  assert.ok(p1.findIndex((l) => l.includes('accept') && l.includes('10.9.1.3')) < p1.findIndex((l) => l.endsWith(' drop')));
});

test('D-09: set and protected-destination elements are sorted, so their order does not change the hash', () => {
  const r = rule({ sourceType: 'TAG', sourceValue: 't', remote: { kind: 'SET', setName: 'web' } });
  const a = ['10.0.0.9', '10.0.0.10/31', 'fd00::2', '10.0.0.1', 'fd00::1/128', '9.0.0.0/8'];
  const b = [...a].reverse();
  for (const be of ['nftables', 'iptables', 'firewalld', 'ufw']) {
    const x = compileHostPolicy(input(be, { rules: [r], sets: { web: a }, protectedDestinations: be === 'ufw' ? [] : ['192.168.50.10', '192.168.50.2'] }));
    const y = compileHostPolicy(input(be, { rules: [r], sets: { web: b }, protectedDestinations: be === 'ufw' ? [] : ['192.168.50.2', '192.168.50.10'] }));
    assert.equal(x.sha256, y.sha256, be);
  }
  const nft = compileHostPolicy(input('nftables', { rules: [r], sets: { web: b } })).text;
  assert.ok(nft.includes('elements = { 9.0.0.0/8, 10.0.0.1, 10.0.0.9, 10.0.0.10/31 }'), 'numeric, not lexical, order');
  assert.ok(nft.includes('elements = { fd00::1/128, fd00::2 }'));
});
