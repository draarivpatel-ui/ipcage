import test from 'node:test';
import { assert } from './helpers.mjs';
import { classifyIp, createIpPolicy, checkIp, parseIp, unwrapIpv6Tunnel } from '../src/index.mjs';

function parts(ip) {
  return ip.split('.').map((part) => Number(part));
}

function hex4(value) {
  return value.toString(16).padStart(4, '0');
}

function ipv4Groups(ip) {
  const [a, b, c, d] = parts(ip);
  return [hex4((a << 8) | b), hex4((c << 8) | d)];
}

function ipv4Hex(ip) {
  return ipv4Groups(ip).join(':');
}

function mapped(ip) {
  return '::ffff:' + ipv4Hex(ip);
}

function translated(ip) {
  return '::ffff:0:' + ipv4Hex(ip);
}

function compatible(ip) {
  return '::' + ip;
}

function nat64(ip) {
  return '64:ff9b::' + ipv4Hex(ip);
}

function nat64Local(ip) {
  const [a, b, c, d] = parts(ip);
  const first16 = hex4((a << 8) | b);
  const group4 = c.toString(16);
  const group5 = (d << 8).toString(16);
  return '64:ff9b:1:' + first16 + ':' + group4 + ':' + group5 + '::';
}

function sixToFour(ip) {
  return '2002:' + ipv4Hex(ip) + '::1';
}

function isatap(ip, upper) {
  return 'fe80::' + (upper ? '200:' : '') + '5efe:' + ipv4Hex(ip);
}

function teredo(ip, server = '192.0.2.1', flags = 0, port = 0) {
  const encoded = parts(ip).map((part) => part ^ 255);
  const serverGroups = ipv4Groups(server);
  const clientGroups = [hex4((encoded[0] << 8) | encoded[1]), hex4((encoded[2] << 8) | encoded[3])];
  const encodedPort = (port ^ 0xffff).toString(16).padStart(4, '0');
  return '2001:0:' + serverGroups.join(':') + ':' + flags.toString(16).padStart(4, '0') + ':' + encodedPort + ':' + clientGroups.join(':');
}

function expectationFor(ip) {
  if (ip === '8.8.8.8') return { scope: 'public', public: true, private: false, metadata: false };
  if (['169.254.169.254', '169.254.170.2', '100.100.100.200', '192.0.0.192'].includes(ip)) return { scope: 'metadata', public: false, private: ip === '100.100.100.200' ? false : true, metadata: true };
  if (ip === '127.0.0.1') return { scope: 'loopback', public: false, private: false, metadata: false };
  if (ip === '10.0.0.1') return { scope: 'private', public: false, private: true, metadata: false };
  return { scope: 'documentation', public: false, private: false, metadata: false };
}

const targets = [
  '127.0.0.1',
  '10.0.0.1',
  '169.254.169.254',
  '169.254.170.2',
  '100.100.100.200',
  '192.0.0.192',
  '8.8.8.8',
  '192.0.2.1'
];

const constructors = [
  ['ipv4-mapped', mapped],
  ['ipv4-translated', translated],
  ['ipv4-compatible', compatible],
  ['nat64', nat64],
  ['nat64-local', nat64Local],
  ['6to4', sixToFour],
  ['isatap', (ip) => isatap(ip, false)],
  ['isatap', (ip) => isatap(ip, true)],
  ['teredo', (ip) => teredo(ip)]
];

for (const target of targets) {
  for (const [type, make] of constructors) {
    test(type + ' tunnel exposes embedded IPv4 target ' + target, () => {
      const input = make(target);
      const parsed = parseIp(input);
      assert.equal(parsed.version, 6);
      assert.equal(parsed.isTunnel, undefined);
      assert.ok(parsed.tunnel, input);
      assert.equal(parsed.tunnel.type, type);
      assert.equal(parsed.tunnel.embeddedIpv4, target);
      assert.equal(parsed.embeddedIpv4, target);
      assert.equal(unwrapIpv6Tunnel(input).embeddedIpv4, target);

      const report = classifyIp(input);
      const expected = expectationFor(target);
      assert.equal(report.valid, true);
      assert.equal(report.version, 6);
      assert.equal(report.effectiveVersion, 4);
      assert.equal(report.embeddedIpv4, target);
      assert.equal(report.isTunnel, true);
      assert.equal(report.scope, expected.scope, input);
      assert.equal(report.isPublic, expected.public, input);
      assert.equal(report.isMetadata, expected.metadata, input);
      if (target === '10.0.0.1') assert.equal(report.isPrivate, true);
    });
  }
}

test('IPv4-mapped hex spelling canonicalizes to dotted mapped form', () => {
  const parsed = parseIp('::ffff:7f00:1');
  assert.equal(parsed.canonical, '::ffff:127.0.0.1');
  assert.equal(parsed.tunnel.type, 'ipv4-mapped');
  assert.equal(parsed.tunnel.embeddedIpv4, '127.0.0.1');
});

test('IPv4-translated hex spelling canonicalizes to dotted translated form', () => {
  const parsed = parseIp('::ffff:0:7f00:1');
  assert.equal(parsed.canonical, '::ffff:0:127.0.0.1');
  assert.equal(parsed.tunnel.type, 'ipv4-translated');
});

test('IPv4-compatible deprecated spelling unwraps last 32 bits', () => {
  const parsed = parseIp('::127.0.0.1');
  assert.equal(parsed.tunnel.type, 'ipv4-compatible');
  assert.equal(parsed.tunnel.embeddedIpv4, '127.0.0.1');
});

test('IPv6 unspecified and loopback are not compatible tunnels', () => {
  assert.equal(parseIp('::').tunnel, null);
  assert.equal(parseIp('::1').tunnel, null);
});

const nat64LocalCases = [
  ['192.0.2.1', '64:ff9b:1:c000:2:100::'],
  ['8.8.8.8', '64:ff9b:1:808:8:800::'],
  ['127.0.0.1', '64:ff9b:1:7f00:0:100::'],
  ['10.20.30.40', '64:ff9b:1:a14:1e:2800::'],
  ['169.254.169.254', '64:ff9b:1:a9fe:a9:fe00::'],
  ['1.2.3.4', '64:ff9b:1:102:3:400::'],
  ['255.255.255.255', '64:ff9b:1:ffff:ff:ff00::'],
  ['0.0.0.0', '64:ff9b:1:0:0:0::'],
  ['100.64.0.1', '64:ff9b:1:6440:0:100::'],
  ['198.51.100.23', '64:ff9b:1:c633:64:1700::']
];

for (const [ip, input] of nat64LocalCases) {
  test('NAT64 local-use RFC 6052 extraction ' + ip, () => {
    const parsed = parseIp(input);
    assert.equal(parsed.tunnel.type, 'nat64-local');
    assert.equal(parsed.tunnel.embeddedIpv4, ip);
    assert.equal(classifyIp(input).embeddedIpv4, ip);
  });
}

test('NAT64 local-use nonzero u octet does not produce a false IPv4 target', () => {
  const input = '64:ff9b:1:c000:ff02:100::';
  const parsed = parseIp(input);
  assert.equal(parsed.tunnel.type, 'nat64-local');
  assert.equal(parsed.tunnel.embeddedIpv4, null);
  const report = classifyIp(input);
  assert.equal(report.embeddedIpv4, null);
  assert.equal(report.scope, 'tunnel');
});

const teredoCases = [
  ['127.0.0.1', '192.0.2.1', 0, 0],
  ['10.0.0.1', '203.0.113.8', 1, 80],
  ['169.254.169.254', '192.0.2.99', 0x8000, 443],
  ['8.8.8.8', '198.51.100.2', 0x4000, 8080],
  ['192.0.2.1', '192.0.2.2', 0xffff, 65535]
];

for (const [client, server, flags, port] of teredoCases) {
  test('Teredo decodes server flags port and XOR client ' + client, () => {
    const input = teredo(client, server, flags, port);
    const tunnel = parseIp(input).tunnel;
    assert.equal(tunnel.type, 'teredo');
    assert.equal(tunnel.embeddedIpv4, client);
    assert.equal(tunnel.serverIpv4, server);
    assert.equal(tunnel.flags, flags);
    assert.equal(tunnel.port, port);
  });
}

test('6to4 extracts bits 16 through 47', () => {
  const tunnel = parseIp('2002:a9fe:a9fe::1').tunnel;
  assert.equal(tunnel.type, '6to4');
  assert.equal(tunnel.embeddedIpv4, '169.254.169.254');
});

test('ISATAP accepts both interface identifier forms', () => {
  assert.equal(parseIp('fe80::5efe:a9fe:a9fe').tunnel.embeddedIpv4, '169.254.169.254');
  assert.equal(parseIp('fe80::200:5efe:a9fe:a9fe').tunnel.embeddedIpv4, '169.254.169.254');
});

test('ordinary public IPv6 is not a tunnel', () => {
  const parsed = parseIp('2606:4700:4700::1111');
  assert.equal(parsed.tunnel, null);
  const report = classifyIp('2606:4700:4700::1111');
  assert.equal(report.isTunnel, false);
  assert.equal(report.scope, 'public');
});

const metadataTunnels = [
  mapped('169.254.169.254'),
  translated('169.254.169.254'),
  compatible('169.254.169.254'),
  nat64('169.254.169.254'),
  nat64Local('169.254.169.254'),
  sixToFour('169.254.169.254'),
  isatap('169.254.169.254', false),
  isatap('169.254.169.254', true),
  teredo('169.254.169.254')
];

for (const input of metadataTunnels) {
  test('default firewall blocks metadata tunnel ' + input, () => {
    const decision = checkIp(input, createIpPolicy());
    assert.equal(decision.allowed, false);
    assert.equal(decision.reason, 'tunnel-transition');
    assert.equal(decision.classification.isMetadata, true);
  });
}

test('allowTunnels still evaluates the embedded private target', () => {
  const policy = createIpPolicy({ allowTunnels: true });
  assert.equal(checkIp(mapped('127.0.0.1'), policy).allowed, false);
  assert.equal(checkIp(mapped('10.0.0.1'), policy).allowed, false);
  assert.equal(checkIp(mapped('169.254.169.254'), policy).allowed, false);
  assert.equal(checkIp(mapped('8.8.8.8'), policy).allowed, true);
});
