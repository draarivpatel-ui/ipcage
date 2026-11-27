import test from 'node:test';
import { assert, expectIpCageError } from './helpers.mjs';
import { canonicalizeIp, parseIp, parseIpv6 } from '../src/index.mjs';

const canonicalCases = [
  ['::', '::'],
  ['::1', '::1'],
  ['0:0:0:0:0:0:0:0', '::'],
  ['0:0:0:0:0:0:0:1', '::1'],
  ['2001:0DB8:0000:0000:0000:0000:0000:0001', '2001:db8::1'],
  ['2001:db8:0:0:1:0:0:1', '2001:db8::1:0:0:1'],
  ['2001:0:0:1:0:0:1:1', '2001::1:0:0:1:1'],
  ['1:0:0:0:1:0:0:0', '1::1:0:0:0'],
  ['0:0:1:0:0:1:0:0', '::1:0:0:1:0:0'],
  ['fe80:0000:0000:0000:0000:0000:0000:0001', 'fe80::1'],
  ['FC00:0000:0000:0000:0000:0000:0000:0001', 'fc00::1'],
  ['FF02:0000:0000:0000:0000:0000:0000:0001', 'ff02::1'],
  ['::ffff:127.0.0.1', '::ffff:127.0.0.1'],
  ['0:0:0:0:0:ffff:7f00:1', '::ffff:127.0.0.1'],
  ['::ffff:7f00:1', '::ffff:127.0.0.1'],
  ['0:0:0:0:ffff:0:7f00:1', '::ffff:0:127.0.0.1'],
  ['::ffff:0:7f00:1', '::ffff:0:127.0.0.1'],
  ['0:0:0:0:0:0:7f00:1', '::127.0.0.1'],
  ['::127.0.0.1', '::127.0.0.1'],
  ['64:ff9b:0:0:0:0:7f00:1', '64:ff9b::127.0.0.1'],
  ['64:ff9b::7f00:1', '64:ff9b::127.0.0.1'],
  ['2002:7f00:1::1', '2002:7f00:1::1'],
  ['2001:0000:0000:0001:0000:0000:0000:0001', '2001:0:0:1::1'],
  ['1:2:3:4:5:6:127.0.0.1', '1:2:3:4:5:6:7f00:1'],
  ['1:2:3:4:5:6:7:8', '1:2:3:4:5:6:7:8'],
  ['abcd:ef01:2345:6789:abcd:ef01:2345:6789', 'abcd:ef01:2345:6789:abcd:ef01:2345:6789'],
  ['[2001:db8::1]', '2001:db8::1'],
  ['[::1]', '::1'],
  ['[::ffff:127.0.0.1]', '::ffff:127.0.0.1']
];

for (const [input, canonical] of canonicalCases) {
  test('IPv6 canonicalizes to RFC 5952 form ' + input, () => {
    const parsed = parseIpv6(input);
    assert.equal(parsed.valid, true);
    assert.equal(parsed.version, 6);
    assert.equal(parsed.canonical, canonical);
    assert.equal(canonicalizeIp(input), canonical);
    assert.equal(parseIp(parsed.canonical).canonical, canonical);
    assert.equal(parsed.groups.length, 8);
    assert.equal(parsed.bytes.length, 16);
    assert.equal(Object.isFrozen(parsed), true);
  });
}

for (let index = 0; index < 40; index += 1) {
  const groups = Array.from({ length: 8 }, (_, group) => ((index + 1) * (group + 3) * 257) % 65536);
  const input = groups.map((group) => group.toString(16).padStart(4, '0')).join(':');
  test('generated full IPv6 round-trips through canonical form ' + index, () => {
    const parsed = parseIpv6(input);
    assert.deepEqual(parsed.groups, groups);
    const canonical = parseIpv6(parsed.canonical);
    assert.deepEqual(canonical.groups, groups);
    assert.equal(canonical.integer, parsed.integer);
    assert.equal(canonical.canonical, parsed.canonical);
  });
}

const invalidCases = [
  [':', 'IPCAGE_IPV6_EMPTY_GROUP'],
  [':::', 'IPCAGE_IPV6_MULTIPLE_COMPRESSIONS'],
  ['1:::2', 'IPCAGE_IPV6_MULTIPLE_COMPRESSIONS'],
  ['1::2::3', 'IPCAGE_IPV6_MULTIPLE_COMPRESSIONS'],
  ['::1::', 'IPCAGE_IPV6_MULTIPLE_COMPRESSIONS'],
  ['1:2:3:4:5:6:7', 'IPCAGE_IPV6_TOO_FEW_GROUPS'],
  ['1:2:3:4:5:6:7:8:9', 'IPCAGE_IPV6_TOO_MANY_GROUPS'],
  ['1:2:3:4:5:6:7:8::', 'IPCAGE_IPV6_TOO_MANY_GROUPS'],
  ['12345::', 'IPCAGE_IPV6_GROUP_TOO_LONG'],
  ['00000::', 'IPCAGE_IPV6_GROUP_TOO_LONG'],
  ['gggg::', 'IPCAGE_IPV6_INVALID_HEX'],
  ['12x4::', 'IPCAGE_IPV6_INVALID_HEX'],
  ['1_:2:3:4:5:6:7:8', 'IPCAGE_IPV6_INVALID_HEX'],
  ['1.2.3.4::', 'IPCAGE_IPV6_INVALID_IPV4'],
  ['1:2:1.2.3.4::', 'IPCAGE_IPV6_INVALID_IPV4'],
  ['::1.2.3.256', 'IPCAGE_IPV6_INVALID_IPV4'],
  ['::01.2.3.4', 'IPCAGE_IPV6_INVALID_IPV4'],
  ['::001.2.3.4', 'IPCAGE_IPV6_INVALID_IPV4'],
  ['::1.2.3.4.', 'IPCAGE_IPV6_INVALID_IPV4'],
  ['::ffff:127.1', 'IPCAGE_IPV6_INVALID_IPV4'],
  ['::ffff:0x7f.0.0.1', 'IPCAGE_IPV6_INVALID_IPV4'],
  ['::ffff:010.0.0.1', 'IPCAGE_IPV6_INVALID_IPV4'],
  ['::ffff:127.0.0.1.', 'IPCAGE_IPV6_INVALID_IPV4'],
  ['fe80::1%eth0', 'IPCAGE_IPV6_ZONE_ID'],
  ['fe80::1%', 'IPCAGE_IPV6_ZONE_ID'],
  ['fe80::1%a%b', 'IPCAGE_IPV6_ZONE_ID'],
  ['[::1', 'IPCAGE_IPV6_BRACKETS'],
  ['::1]', 'IPCAGE_IPV6_BRACKETS'],
  ['[[::1]]', 'IPCAGE_IPV6_BRACKETS'],
  ['[]', 'IPCAGE_IPV6_BRACKETS'],
  ['[::1]x', 'IPCAGE_IPV6_BRACKETS'],
  ['x[::1]', 'IPCAGE_IPV6_BRACKETS'],
  ['1::2:3:4:5:6:7:8', 'IPCAGE_IPV6_TOO_MANY_GROUPS']
];

for (const [input, code] of invalidCases) {
  test('IPv6 rejects invalid literal ' + JSON.stringify(input) + ' with ' + code, () => {
    expectIpCageError(() => parseIpv6(input), code);
  });
}

test('bracketed IPv6 records bracket state', () => {
  assert.equal(parseIpv6('[::1]').bracketed, true);
  assert.equal(parseIpv6('::1').bracketed, false);
});

test('zone identifiers are explicit opt-in and bounded', () => {
  expectIpCageError(() => parseIpv6('fe80::1%eth0'), 'IPCAGE_IPV6_ZONE_ID');
  const parsed = parseIpv6('fe80::1%eth0', { allowZoneIds: true });
  assert.equal(parsed.zone, 'eth0');
  assert.equal(parsed.canonical, 'fe80::1');
  assert.throws(() => parseIpv6('fe80::1%bad zone', { allowZoneIds: true }), (error) => error && ['IPCAGE_IPV6_ZONE_ID', 'IPCAGE_WHITESPACE'].includes(error.code));
  expectIpCageError(() => parseIpv6('fe80::1%' + 'a'.repeat(33), { allowZoneIds: true }), 'IPCAGE_IPV6_ZONE_ID');
});

const zoneAccepted = ['eth0', 'en0', 'vlan.10', 'zone_1', 'a-b'];
for (const zone of zoneAccepted) {
  test('simple ASCII zone identifier can be opted in ' + zone, () => {
    const parsed = parseIpv6('fe80::1%' + zone, { allowZoneIds: true });
    assert.equal(parsed.zone, zone);
    assert.equal(parsed.canonical, 'fe80::1');
  });
}

const whitespaceV6 = [' ::1', '::1 ', '::\t1', '2001:db8::\n1', '2001:db8::\u00a01'];
for (const input of whitespaceV6) {
  test('IPv6 whitespace rejected ' + JSON.stringify(input), () => {
    assert.throws(() => parseIp(input), (error) => error && ['IPCAGE_WHITESPACE', 'IPCAGE_CONTROL_CHARACTER'].includes(error.code));
  });
}

const hiddenV6 = [
  ['::1\u0000', 'IPCAGE_CONTROL_CHARACTER'],
  ['::1\u0085', 'IPCAGE_CONTROL_CHARACTER'],
  ['::1\u200e', 'IPCAGE_BIDI_CONTROL'],
  ['::1\u202e', 'IPCAGE_BIDI_CONTROL'],
  ['::1\u2066', 'IPCAGE_BIDI_CONTROL'],
  ['::1\ufeff', 'IPCAGE_BIDI_CONTROL']
];
for (const [input, code] of hiddenV6) {
  test('IPv6 hidden control rejected ' + code, () => {
    expectIpCageError(() => parseIp(input), code);
  });
}

test('IPv6 output is deeply immutable', () => {
  const parsed = parseIpv6('2001:db8::1');
  assert.throws(() => { parsed.canonical = '::1'; }, TypeError);
  assert.throws(() => { parsed.groups[0] = 0; }, TypeError);
  assert.throws(() => { parsed.bytes.push(1); }, TypeError);
});

test('IPv6 nonstring and overlong input rejected', () => {
  for (const value of [null, undefined, 1, true, {}, []]) {
    expectIpCageError(() => parseIpv6(value), 'IPCAGE_INVALID_INPUT');
  }
  expectIpCageError(() => parseIpv6('1'.repeat(256)), 'IPCAGE_INPUT_TOO_LONG');
  expectIpCageError(() => parseIpv6('::1', { maxInputLength: 2 }), 'IPCAGE_INPUT_TOO_LONG');
});

test('IPv6 options are strictly validated', () => {
  for (const options of [{ nope: true }, { allowZoneIds: 1 }, { maxInputLength: 0 }, { maxInputLength: '10' }]) {
    expectIpCageError(() => parseIpv6('::1', options), 'IPCAGE_INVALID_OPTIONS');
  }
});
