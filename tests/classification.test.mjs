import test from 'node:test';
import { assert, assertHasCode } from './helpers.mjs';
import { IPV4_SPECIAL_RANGES, IPV6_SPECIAL_RANGES, classifyIp, isPublicIp, rangeNamesFor } from '../src/index.mjs';

const ipv4Cases = [
  ['0.1.2.3', 'unspecified', 'ipv4-this-network'],
  ['10.0.0.0', 'private', 'rfc1918-10'],
  ['10.255.255.255', 'private', 'rfc1918-10'],
  ['100.64.0.0', 'cgnat', 'rfc6598-shared-address-space'],
  ['100.127.255.255', 'cgnat', 'rfc6598-shared-address-space'],
  ['127.0.0.0', 'loopback', 'rfc1122-loopback'],
  ['127.255.255.255', 'loopback', 'rfc1122-loopback'],
  ['169.254.0.1', 'link-local', 'rfc3927-link-local'],
  ['169.254.255.255', 'link-local', 'rfc3927-link-local'],
  ['172.16.0.0', 'private', 'rfc1918-172'],
  ['172.31.255.255', 'private', 'rfc1918-172'],
  ['192.0.0.1', 'protocol', 'ietf-protocol-assignments'],
  ['192.0.2.1', 'documentation', 'test-net-1'],
  ['192.31.196.1', 'protocol', 'as112-ipv4'],
  ['192.52.193.1', 'protocol', 'amt'],
  ['192.88.99.1', 'protocol', '6to4-relay-anycast'],
  ['192.168.0.0', 'private', 'rfc1918-192'],
  ['192.168.255.255', 'private', 'rfc1918-192'],
  ['192.175.48.1', 'protocol', 'direct-delegation-as112'],
  ['198.18.0.0', 'benchmark', 'rfc2544-benchmarking'],
  ['198.19.255.255', 'benchmark', 'rfc2544-benchmarking'],
  ['198.51.100.1', 'documentation', 'test-net-2'],
  ['203.0.113.1', 'documentation', 'test-net-3'],
  ['224.0.0.1', 'multicast', 'ipv4-multicast'],
  ['239.255.255.255', 'multicast', 'ipv4-multicast'],
  ['240.0.0.1', 'reserved', 'ipv4-reserved-class-e'],
  ['255.255.255.254', 'reserved', 'ipv4-reserved-class-e'],
  ['255.255.255.255', 'broadcast', 'ipv4-limited-broadcast']
];

for (const [ip, scope, name] of ipv4Cases) {
  test('IPv4 special classification ' + ip + ' is ' + scope, () => {
    const report = classifyIp(ip);
    assert.equal(report.valid, true);
    assert.equal(report.version, 4);
    assert.equal(report.scope, scope);
    assert.equal(report.ranges.some((range) => range.name === name), true, name);
    assert.equal(report.isPublic, false);
    assertHasCode(report, {
      'unspecified': 'IPCAGE_SCOPE_UNSPECIFIED',
      'private': 'IPCAGE_SCOPE_PRIVATE',
      'cgnat': 'IPCAGE_SCOPE_CGNAT',
      'loopback': 'IPCAGE_SCOPE_LOOPBACK',
      'link-local': 'IPCAGE_SCOPE_LINK_LOCAL',
      'protocol': 'IPCAGE_SCOPE_PROTOCOL',
      'documentation': 'IPCAGE_SCOPE_DOCUMENTATION',
      'benchmark': 'IPCAGE_SCOPE_BENCHMARK',
      'multicast': 'IPCAGE_SCOPE_MULTICAST',
      'reserved': 'IPCAGE_SCOPE_RESERVED',
      'broadcast': 'IPCAGE_SCOPE_BROADCAST'
    }[scope]);
  });
}

const ipv4Outside = [
  ['9.255.255.255', '10.0.0.0'],
  ['11.0.0.0', '10.255.255.255'],
  ['100.63.255.255', '100.64.0.0'],
  ['100.128.0.0', '100.127.255.255'],
  ['126.255.255.255', '127.0.0.0'],
  ['128.0.0.0', '127.255.255.255'],
  ['169.253.255.255', '169.254.0.0'],
  ['169.255.0.0', '169.254.255.255'],
  ['172.15.255.255', '172.16.0.0'],
  ['172.32.0.0', '172.31.255.255'],
  ['192.167.255.255', '192.168.0.0'],
  ['192.169.0.0', '192.168.255.255'],
  ['223.255.255.255', '224.0.0.0']
];

for (const [outside, inside] of ipv4Outside) {
  test('IPv4 boundary outside is public while inside is special ' + outside + ' versus ' + inside, () => {
    const outer = classifyIp(outside);
    const inner = classifyIp(inside);
    assert.equal(outer.scope === 'public' || outer.scope === 'unspecified', true);
    assert.equal(inner.scope === 'public', false);
  });
}

const metadataCases = [
  ['169.254.169.254', 'cloud-metadata-ipv4'],
  ['169.254.170.2', 'aws-ecs-task-metadata'],
  ['100.100.100.200', 'alibaba-cloud-metadata'],
  ['168.63.129.16', 'azure-wireserver'],
  ['192.0.0.192', 'cloud-metadata-192-0-0-192'],
  ['fd00:ec2::254', 'aws-ipv6-metadata']
];

for (const [ip, name] of metadataCases) {
  test('cloud metadata endpoint is critical metadata ' + ip, () => {
    const report = classifyIp(ip);
    assert.equal(report.scope, 'metadata');
    assert.equal(report.isMetadata, true);
    assert.equal(report.isPublic, false);
    assert.equal(report.ranges[0].name, name);
    assert.equal(report.findings.some((finding) => finding.severity === 'critical'), true);
  });
}

const ipv6Cases = [
  ['::', 'unspecified', 'ipv6-unspecified'],
  ['::1', 'loopback', 'ipv6-loopback'],
  ['100::1', 'discard', 'discard-only'],
  ['2001:2::1', 'benchmark', 'ipv6-benchmarking'],
  ['2001:db8::1', 'documentation', 'ipv6-documentation'],
  ['2001:10::1', 'protocol', 'orchid-deprecated'],
  ['fc00::1', 'unique-local', 'ipv6-unique-local'],
  ['fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 'unique-local', 'ipv6-unique-local'],
  ['fe80::1', 'link-local', 'ipv6-link-local'],
  ['febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 'link-local', 'ipv6-link-local'],
  ['ff00::1', 'multicast', 'ipv6-multicast'],
  ['ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 'multicast', 'ipv6-multicast']
];

for (const [ip, scope, name] of ipv6Cases) {
  test('IPv6 special classification ' + ip + ' is ' + scope, () => {
    const report = classifyIp(ip);
    assert.equal(report.scope, scope);
    assert.equal(report.ranges.some((range) => range.name === name), true, name);
    assert.equal(report.isPublic, false);
  });
}

const publicIps = ['8.8.8.8', '1.1.1.1', '9.255.255.255', '11.0.0.1', '172.15.0.1', '172.32.0.1', '192.167.1.1', '192.169.0.1', '203.0.114.1', '223.1.1.1'];
for (const ip of publicIps) {
  test('public IPv4 classification ' + ip, () => {
    const report = classifyIp(ip);
    assert.equal(report.scope, 'public');
    assert.equal(report.isPublic, true);
    assert.equal(report.isPrivate, false);
    assert.equal(report.isMetadata, false);
    assert.equal(isPublicIp(ip), true);
    assertHasCode(report, 'IPCAGE_SCOPE_PUBLIC');
  });
}

const publicV6 = ['2001:4860:4860::8888', '2606:4700:4700::1111', '2001:500::1'];
for (const ip of publicV6) {
  test('public IPv6 classification ' + ip, () => {
    const report = classifyIp(ip);
    assert.equal(report.scope, 'public', report.ranges.map((range) => range.name).join(','));
    assert.equal(report.isPublic, true);
  });
}

const additionalIanaCases = [
  ['0.0.0.0', 'ipv4-this-host'],
  ['192.0.0.7', 'ipv4-service-continuity'],
  ['192.0.0.8', 'ipv4-dummy-address'],
  ['192.0.0.9', 'port-control-protocol-anycast'],
  ['192.0.0.10', 'turn-anycast'],
  ['192.0.0.170', 'nat64-dns64-discovery-170'],
  ['192.0.0.171', 'nat64-dns64-discovery-171'],
  ['192.88.99.2', '6a44-relay-anycast'],
  ['100:0:0:1::1', 'dummy-ipv6-prefix'],
  ['2001:1::1', 'port-control-protocol-anycast-v6'],
  ['2001:1::2', 'turn-anycast-v6'],
  ['2001:1::3', 'dns-sd-registration-anycast'],
  ['2001:3::1', 'amt-v6'],
  ['2001:4:112::1', 'as112-v6'],
  ['2001:20::1', 'orchidv2'],
  ['2001:30::1', 'drone-remote-id-det'],
  ['2620:4f:8000::1', 'direct-delegation-as112-v6'],
  ['3fff:abc::1', 'ipv6-documentation-expanded'],
  ['5f00::1', 'srv6-sids']
];

for (const [ip, name] of additionalIanaCases) {
  test('current IANA special registry entry is named ' + ip, () => {
    const report = classifyIp(ip);
    assert.equal(report.ranges.some((range) => range.name === name), true, name);
    assert.equal(report.isPublic, false);
  });
}

test('private and unique-local booleans are exact', () => {
  assert.equal(classifyIp('10.0.0.1').isPrivate, true);
  assert.equal(classifyIp('172.16.0.1').isPrivate, true);
  assert.equal(classifyIp('192.168.0.1').isPrivate, true);
  assert.equal(classifyIp('fc00::1').isPrivate, true);
  assert.equal(classifyIp('100.64.0.1').isPrivate, false);
  assert.equal(classifyIp('169.254.0.1').isPrivate, false);
});

test('classification reports invalid input without throwing', () => {
  const report = classifyIp('not-an-ip');
  assert.equal(report.valid, false);
  assert.equal(report.scope, 'invalid');
  assert.equal(report.canonical, null);
  assert.equal(report.isPublic, false);
  assert.equal(report.findings.length > 0, true);
});

test('range tables are frozen and broad enough', () => {
  assert.equal(Object.isFrozen(IPV4_SPECIAL_RANGES), true);
  assert.equal(Object.isFrozen(IPV6_SPECIAL_RANGES), true);
  assert.ok(IPV4_SPECIAL_RANGES.length >= 20);
  assert.ok(IPV6_SPECIAL_RANGES.length >= 15);
});

test('rangeNamesFor exposes stable range names', () => {
  assert.equal(rangeNamesFor('127.0.0.1').includes('rfc1122-loopback'), true);
  assert.equal(rangeNamesFor('::ffff:127.0.0.1').includes('ipv4-mapped-ipv6'), true);
});
