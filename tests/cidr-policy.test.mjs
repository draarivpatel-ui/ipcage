import test from 'node:test';
import { assert, expectIpCageError } from './helpers.mjs';
import { checkIp, createCidrSet, createIpPolicy, isPublicIp, parseCidr } from '../src/index.mjs';

const validCidrs = [
  ['0.0.0.0/0', 4, 0],
  ['10.0.0.0/8', 4, 8],
  ['127.0.0.0/8', 4, 8],
  ['169.254.169.254/32', 4, 32],
  ['192.168.0.0/16', 4, 16],
  ['::/0', 6, 0],
  ['::1/128', 6, 128],
  ['2001:db8::/32', 6, 32],
  ['fc00::/7', 6, 7],
  ['fe80::/10', 6, 10],
  ['64:ff9b::/96', 6, 96],
  ['2002::/16', 6, 16]
];

for (const [input, version, prefix] of validCidrs) {
  test('parseCidr accepts strict network ' + input, () => {
    const parsed = parseCidr(input);
    assert.equal(parsed.valid, true);
    assert.equal(parsed.version, version);
    assert.equal(parsed.prefixLength, prefix);
    assert.equal(parsed.canonical, input.includes(':') ? parsed.canonical : input);
    assert.equal(parsed.hostBitsSet, false);
    assert.equal(parsed.end >= parsed.start, true);
    assert.equal(Object.isFrozen(parsed), true);
  });
}

const invalidCidrs = [
  ['', 'IPCAGE_INVALID_CIDR'],
  ['10.0.0.0', 'IPCAGE_INVALID_CIDR'],
  ['10.0.0.0/', 'IPCAGE_CIDR_PREFIX_LENGTH'],
  ['/8', 'IPCAGE_INVALID_INPUT'],
  ['10.0.0.0//8', 'IPCAGE_INVALID_CIDR'],
  ['10.0.0.0/08', 'IPCAGE_CIDR_PREFIX_LENGTH'],
  ['10.0.0.0/33', 'IPCAGE_CIDR_PREFIX_LENGTH'],
  ['::1/129', 'IPCAGE_CIDR_PREFIX_LENGTH'],
  ['::1/-1', 'IPCAGE_CIDR_PREFIX_LENGTH'],
  ['::1/abc', 'IPCAGE_CIDR_PREFIX_LENGTH'],
  ['10.0.0.1/8', 'IPCAGE_CIDR_HOST_BITS'],
  ['192.168.1.1/16', 'IPCAGE_CIDR_HOST_BITS'],
  ['2001:db8::1/32', 'IPCAGE_CIDR_HOST_BITS']
];

for (const [input, code] of invalidCidrs) {
  test('parseCidr rejects invalid strict input ' + input, () => {
    expectIpCageError(() => parseCidr(input), code);
  });
}

test('host bits can be normalized only by explicit option', () => {
  const parsed = parseCidr('10.20.30.40/8', { rejectHostBits: false });
  assert.equal(parsed.hostBitsSet, true);
  assert.equal(parsed.canonical, '10.0.0.0/8');
  const parsed6 = parseCidr('2001:db8::1/32', { rejectHostBits: false });
  assert.equal(parsed6.canonical, '2001:db8::/32');
});

test('CIDR sizes are exact bigint powers', () => {
  assert.equal(parseCidr('0.0.0.0/0').size, 1n << 32n);
  assert.equal(parseCidr('255.255.255.255/32').size, 1n);
  assert.equal(parseCidr('::/0').size, 1n << 128n);
  assert.equal(parseCidr('::1/128').size, 1n);
});

const boundaryCases = [
  ['10.0.0.0/8', '10.0.0.0', true],
  ['10.0.0.0/8', '10.255.255.255', true],
  ['10.0.0.0/8', '9.255.255.255', false],
  ['10.0.0.0/8', '11.0.0.0', false],
  ['172.16.0.0/12', '172.16.0.0', true],
  ['172.16.0.0/12', '172.31.255.255', true],
  ['172.16.0.0/12', '172.32.0.0', false],
  ['192.168.0.0/16', '192.168.255.255', true],
  ['192.168.0.0/16', '192.169.0.0', false],
  ['2001:db8::/32', '2001:db8:ffff:ffff:ffff:ffff:ffff:ffff', true],
  ['2001:db8::/32', '2001:db9::', false],
  ['fc00::/7', 'fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', true],
  ['fc00::/7', 'fe00::', false],
  ['fe80::/10', 'febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff', true],
  ['fe80::/10', 'fec0::', false]
];

for (const [cidr, ip, expected] of boundaryCases) {
  test('CIDR boundary match ' + ip + ' in ' + cidr + ' is ' + expected, () => {
    const set = createCidrSet([cidr]);
    assert.equal(set.contains(ip), expected);
    assert.equal(set.match(ip) !== null, expected);
  });
}

test('CIDR sets deduplicate and select the most specific match', () => {
  const set = createCidrSet(['10.0.0.0/8', '10.0.0.0/8', '10.1.0.0/16', '10.1.2.0/24']);
  assert.equal(set.size, 3);
  assert.equal(set.match('10.1.2.3').cidr, '10.1.2.0/24');
  assert.equal(set.match('10.1.3.3').cidr, '10.1.0.0/16');
  assert.equal(set.match('10.2.3.3').cidr, '10.0.0.0/8');
});

const tunnelMatches = [
  '::ffff:127.0.0.1',
  '64:ff9b::7f00:1',
  '2002:7f00:1::1',
  'fe80::5efe:7f00:1',
  '2001:0:c000:201:0:ffff:80ff:fffe'
];

for (const input of tunnelMatches) {
  test('IPv4 CIDR matches embedded tunnel target ' + input, () => {
    const set = createCidrSet(['127.0.0.0/8']);
    assert.equal(set.contains(input), true, input);
    assert.equal(set.match(input).cidr, '127.0.0.0/8');
  });
}

test('IPv6 tunnel outer CIDR still matches when no IPv4 rule exists', () => {
  const set = createCidrSet(['::ffff:0:0/96']);
  assert.equal(set.contains('::ffff:127.0.0.1'), true);
});

test('empty CIDR set matches nothing and invalid input matches nothing', () => {
  const set = createCidrSet([]);
  assert.equal(set.contains('127.0.0.1'), false);
  assert.equal(createCidrSet(['127.0.0.0/8']).contains('not-an-ip'), false);
});

test('CIDR set is immutable and validates entry count and input types', () => {
  const set = createCidrSet(['127.0.0.0/8']);
  assert.equal(Object.isFrozen(set), true);
  assert.throws(() => { set.size = 99; }, TypeError);
  expectIpCageError(() => createCidrSet('127.0.0.0/8'), 'IPCAGE_INVALID_INPUT');
  expectIpCageError(() => createCidrSet(['127.0.0.0/8'], { maxEntries: 0 }), 'IPCAGE_INVALID_OPTIONS');
  expectIpCageError(() => createCidrSet(['127.0.0.0/8', '10.0.0.0/8'], { maxEntries: 1 }), 'IPCAGE_CIDR_TOO_MANY_ENTRIES');
});

function reason(input, options) {
  return checkIp(input, createIpPolicy(options)).reason;
}

const policyCases = [
  ['8.8.8.8', {}, true, 'public'],
  ['127.0.0.1', {}, false, 'scope-loopback'],
  ['127.0.0.1', { allowLoopback: true }, true, 'scope-loopback'],
  ['10.0.0.1', {}, false, 'scope-private'],
  ['10.0.0.1', { allowPrivate: true }, true, 'scope-private'],
  ['fc00::1', { allowPrivate: true }, true, 'scope-unique-local'],
  ['169.254.1.1', {}, false, 'scope-link-local'],
  ['169.254.1.1', { allowLinkLocal: true }, true, 'scope-link-local'],
  ['100.64.0.1', {}, false, 'scope-cgnat'],
  ['100.64.0.1', { allowCgnat: true }, true, 'scope-cgnat'],
  ['169.254.169.254', {}, false, 'scope-metadata'],
  ['169.254.169.254', { allowMetadata: true }, true, 'scope-metadata'],
  ['192.0.2.1', {}, false, 'scope-documentation'],
  ['192.0.2.1', { allowDocumentation: true }, true, 'scope-documentation'],
  ['198.18.0.1', { allowBenchmark: true }, true, 'scope-benchmark'],
  ['224.0.0.1', { allowMulticast: true }, true, 'scope-multicast'],
  ['240.0.0.1', { allowReserved: true }, true, 'scope-reserved'],
  ['0.0.0.0', { allowUnspecified: true }, true, 'scope-unspecified'],
  ['255.255.255.255', { allowBroadcast: true }, true, 'scope-broadcast'],
  ['192.0.0.1', { allowProtocol: true }, true, 'scope-protocol'],
  ['100::1', { allowDiscard: true }, true, 'scope-discard']
];

for (const [ip, options, allowed, expectedReason] of policyCases) {
  test('policy scope decision ' + ip + ' is ' + expectedReason, () => {
    const decision = checkIp(ip, createIpPolicy(options));
    assert.equal(decision.allowed, allowed);
    assert.equal(decision.reason, expectedReason);
    assert.equal(decision.action, allowed ? 'allow' : 'deny');
    assert.equal(Object.isFrozen(decision), true);
  });
}

test('deny CIDR overrides allow CIDR and category toggles', () => {
  const policy = createIpPolicy({ allowPrivate: true, allowCidrs: ['10.0.0.0/8'], denyCidrs: ['10.1.0.0/16'] });
  assert.equal(checkIp('10.1.0.1', policy).allowed, false);
  assert.equal(checkIp('10.1.0.1', policy).reason, 'deny-cidr');
  assert.equal(checkIp('10.2.0.1', policy).allowed, true);
});

test('deny IPv4 CIDR catches transition tunnel representations', () => {
  const policy = createIpPolicy({ denyCidrs: ['169.254.169.254/32'], allowTunnels: true });
  for (const input of ['169.254.169.254', '::ffff:a9fe:a9fe', '64:ff9b::a9fe:a9fe', '2002:a9fe:a9fe::1']) {
    const decision = checkIp(input, policy);
    assert.equal(decision.allowed, false, input);
    assert.equal(decision.reason, 'deny-cidr');
  }
});

test('unresolved NAT64 local tunnel remains fail closed even when tunnels are allowed', () => {
  const policy = createIpPolicy({ allowTunnels: true });
  const decision = checkIp('64:ff9b:1:c000:ff02:100::', policy);
  assert.equal(decision.allowed, false);
  assert.equal(decision.reason, 'tunnel-unresolved');
});

test('allow CIDR cannot override metadata or tunnel fail-closed confirmation', () => {
  const policy = createIpPolicy({ allowCidrs: ['169.254.169.254/32', '10.0.0.0/8'] });
  assert.equal(checkIp('169.254.169.254', policy).allowed, false);
  assert.equal(checkIp('::ffff:10.0.0.1', policy).allowed, false);
  assert.equal(checkIp('10.0.0.1', policy).allowed, true);
});

test('policy accepts plain options and created policy objects', () => {
  assert.equal(checkIp('127.0.0.1', { allowLoopback: true }).allowed, true);
  assert.equal(checkIp('127.0.0.1', createIpPolicy({ allowLoopback: true })).allowed, true);
});

test('default policy is immutable and fail closed', () => {
  const policy = createIpPolicy();
  assert.equal(Object.isFrozen(policy), true);
  for (const key of ['allowPrivate', 'allowLoopback', 'allowLinkLocal', 'allowCgnat', 'allowTunnels', 'allowMetadata']) assert.equal(policy[key], false, key);
  assert.equal(checkIp('127.0.0.1').allowed, false);
  assert.equal(checkIp('8.8.8.8').allowed, true);
});

test('invalid policy options are rejected', () => {
  for (const options of [{ nope: 1 }, { allowPrivate: 1 }, { allowCidrs: '10.0.0.0/8' }, { denyCidrs: [1] }, []]) {
    expectIpCageError(() => createIpPolicy(options), 'IPCAGE_INVALID_OPTIONS');
  }
});

test('isPublicIp agrees with classification for public and invalid input', () => {
  assert.equal(isPublicIp('8.8.8.8'), true);
  assert.equal(isPublicIp('10.0.0.1'), false);
  assert.equal(isPublicIp('not-an-ip'), false);
});
