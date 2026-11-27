import test from 'node:test';
import { assert, expectIpCageError } from './helpers.mjs';
import { createCidrSet, extractClientIp, normalizeHeaderInput } from '../src/index.mjs';

const trust = ['10.0.0.0/8', '192.0.2.0/24'];
const remote = '10.0.0.2';

function xff(value, options = {}) {
  return extractClientIp({ 'x-forwarded-for': value }, { remoteAddress: remote, trustedProxies: trust, ...options });
}

test('XFF right-to-left extraction selects first untrusted client', () => {
  const result = xff('198.51.100.8, 10.0.0.4, 10.0.0.5');
  assert.equal(result.ip, '198.51.100.8');
  assert.equal(result.source, 'x-forwarded-for');
  assert.equal(result.trusted, true);
  assert.equal(result.untrustedIndex, 0);
});

test('XFF spoofed left entries cannot hide behind a closer untrusted entry', () => {
  const result = xff('127.0.0.1, 203.0.113.9, 10.0.0.4');
  assert.equal(result.ip, '203.0.113.9');
  assert.equal(result.untrustedIndex, 1);
});

test('untrusted immediate peer causes all forwarding headers to be ignored', () => {
  const result = extractClientIp({ 'x-forwarded-for': '198.51.100.8' }, { remoteAddress: '8.8.8.8', trustedProxies: trust });
  assert.equal(result.ip, '8.8.8.8');
  assert.equal(result.source, 'remote');
  assert.equal(result.trusted, false);
  assert.equal(result.chain.length, 0);
});

test('missing forwarding headers use trusted remote address', () => {
  const result = extractClientIp({}, { remoteAddress: remote, trustedProxies: trust });
  assert.equal(result.ip, remote);
  assert.equal(result.source, 'remote');
  assert.equal(result.trusted, true);
});

test('all trusted chain selects leftmost entry', () => {
  const result = xff('10.0.0.8, 10.0.0.9, 10.0.0.4');
  assert.equal(result.ip, '10.0.0.8');
  assert.equal(result.untrustedIndex, 0);
  assert.equal(result.findings.length, 1);
});

test('malformed first untrusted XFF entry fails closed', () => {
  const result = xff('198.51.100.8, not-an-ip, 10.0.0.4');
  assert.equal(result.ip, null);
  assert.equal(result.findings[0].code, 'IPCAGE_CLIENT_IP_INVALID');
});

test('garbage left of valid untrusted entry does not skip leftward', () => {
  const result = xff('garbage, 203.0.113.9, 10.0.0.4');
  assert.equal(result.ip, '203.0.113.9');
});

const xffValid = [
  ['198.51.100.1', '198.51.100.1'],
  ['192.0.2.4', '192.0.2.4'],
  ['2001:db8::1', '2001:db8::1'],
  ['[2001:db8::1]', '2001:db8::1'],
  ['198.51.100.1:443', '198.51.100.1'],
  ['[2001:db8::1]:443', '2001:db8::1']
];

for (const [entry, expected] of xffValid) {
  test('XFF parser canonicalizes entry ' + entry, () => {
    assert.equal(xff(entry + ', 10.0.0.4').ip, expected);
  });
}

const xffInvalid = ['', 'unknown', 'hidden', '_obfuscated', '999.1.1.1', '0177.0.0.1', '[2001:db8::1', '2001:db8::1]:443'];
for (const entry of xffInvalid) {
  test('XFF malformed entry fails closed ' + JSON.stringify(entry), () => {
    const result = xff(entry + ', 10.0.0.4');
    assert.equal(result.ip, null, entry);
  });
}

test('RFC 7239 Forwarded selects first untrusted for parameter', () => {
  const result = extractClientIp(
    { forwarded: 'for=198.51.100.8;proto=https;by=10.0.0.4, for=10.0.0.5' },
    { remoteAddress: remote, trustedProxies: trust }
  );
  assert.equal(result.ip, '198.51.100.8');
  assert.equal(result.source, 'forwarded');
});

test('Forwarded quoted bracketed IPv6 and port are accepted', () => {
  const result = extractClientIp(
    { forwarded: 'for="[2001:db8::99]:4711";proto=https, for=10.0.0.5' },
    { remoteAddress: remote, trustedProxies: trust }
  );
  assert.equal(result.ip, '2001:db8::99');
});

test('Forwarded IPv4 with port is accepted', () => {
  const result = extractClientIp(
    { forwarded: 'for=198.51.100.8:8080, for=10.0.0.5' },
    { remoteAddress: remote, trustedProxies: trust }
  );
  assert.equal(result.ip, '198.51.100.8');
});

test('Forwarded unknown or missing for entry fails closed when first untrusted', () => {
  for (const header of ['for=unknown, for=10.0.0.5', 'proto=https, for=10.0.0.5', 'for=hidden, for=10.0.0.5']) {
    const result = extractClientIp({ forwarded: header }, { remoteAddress: remote, trustedProxies: trust });
    assert.equal(result.ip, null, header);
  }
});

test('Forwarded preferred by default when both headers exist', () => {
  const result = extractClientIp(
    { forwarded: 'for=198.51.100.8, for=10.0.0.5', 'x-forwarded-for': '203.0.113.9, 10.0.0.5' },
    { remoteAddress: remote, trustedProxies: trust }
  );
  assert.equal(result.ip, '198.51.100.8');
  assert.equal(result.source, 'forwarded');
});

test('preferForwarded false selects XFF when both exist', () => {
  const result = extractClientIp(
    { forwarded: 'for=198.51.100.8, for=10.0.0.5', 'x-forwarded-for': '203.0.113.9, 10.0.0.5' },
    { remoteAddress: remote, trustedProxies: trust, preferForwarded: false }
  );
  assert.equal(result.ip, '203.0.113.9');
  assert.equal(result.source, 'x-forwarded-for');
});

test('fallback to the other forwarding header when preferred header is absent', () => {
  const onlyXff = extractClientIp({ 'x-forwarded-for': '203.0.113.9, 10.0.0.5' }, { remoteAddress: remote, trustedProxies: trust });
  assert.equal(onlyXff.ip, '203.0.113.9');
  const onlyForwarded = extractClientIp({ forwarded: 'for=198.51.100.8, for=10.0.0.5' }, { remoteAddress: remote, trustedProxies: trust, preferForwarded: false });
  assert.equal(onlyForwarded.ip, '198.51.100.8');
});

test('header names are case insensitive and object array values are combined', () => {
  const result = extractClientIp({ 'X-Forwarded-For': ['198.51.100.8, 10.0.0.4', '10.0.0.5'] }, { remoteAddress: remote, trustedProxies: trust });
  assert.equal(result.ip, '198.51.100.8');
});

test('Map header input works', () => {
  const headers = new Map([['x-forwarded-for', '198.51.100.8, 10.0.0.4']]);
  assert.equal(extractClientIp(headers, { remoteAddress: remote, trustedProxies: trust }).ip, '198.51.100.8');
});

test('array pair header input preserves repeated fields', () => {
  const headers = [['x-forwarded-for', '198.51.100.8, 10.0.0.4'], ['X-Forwarded-For', '10.0.0.5']];
  assert.equal(extractClientIp(headers, { remoteAddress: remote, trustedProxies: trust }).ip, '198.51.100.8');
});

test('CIDR set object can be supplied as trusted proxy set', () => {
  const result = extractClientIp({ 'x-forwarded-for': '198.51.100.8, 10.0.0.4' }, { remoteAddress: remote, trustedProxies: createCidrSet(trust) });
  assert.equal(result.ip, '198.51.100.8');
});

test('trusted proxy trust uses exact CIDR matching and tunnels cannot bypass trust semantics accidentally', () => {
  const result = extractClientIp({ 'x-forwarded-for': '198.51.100.8' }, { remoteAddress: '::ffff:10.0.0.2', trustedProxies: trust });
  assert.equal(result.trusted, true);
  assert.equal(result.ip, '198.51.100.8');
});

test('normalizeHeaderInput returns case normalized names', () => {
  const normalized = normalizeHeaderInput({ 'X-Forwarded-For': 'a' });
  assert.equal(normalized.get('x-forwarded-for'), 'a');
  assert.equal(normalized.get('X-Forwarded-For'), undefined);
});

const invalidHeaders = [
  [{ 'x-forwarded-for': 'bad\u0000value' }, 'control'],
  [{ 'x-forwarded-for': 'bad\u202evalue' }, 'bidi'],
  [{ 'bad header': 'value' }, 'name'],
  [{ 'x-forwarded-for': 'x'.repeat(20000) }, 'length'],
  [[['x-forwarded-for']], 'pair']
];

for (const [headers, label] of invalidHeaders) {
  test('invalid forwarding header input is rejected ' + label, () => {
    assert.throws(() => extractClientIp(headers, { remoteAddress: remote, trustedProxies: trust }), (error) => error && error.name === 'IpCageError');
  });
}

test('extractClientIp requires remoteAddress for strict trust evaluation', () => {
  expectIpCageError(() => extractClientIp({}, { trustedProxies: trust }), 'IPCAGE_INVALID_OPTIONS');
});

test('extractClientIp validates malformed remoteAddress', () => {
  expectIpCageError(() => extractClientIp({}, { remoteAddress: 'bad', trustedProxies: trust }), 'IPCAGE_TRUSTED_PROXY_INVALID');
});

test('extractClientIp validates trustedProxies shape', () => {
  expectIpCageError(() => extractClientIp({}, { remoteAddress: remote, trustedProxies: '10.0.0.0/8' }), 'IPCAGE_INVALID_OPTIONS');
});

test('extractClientIp validates malformed trusted CIDRs', () => {
  assert.throws(() => extractClientIp({}, { remoteAddress: remote, trustedProxies: ['bad/8'] }), /IPCAGE_/);
});

test('header chain entry count is bounded', () => {
  const chain = Array.from({ length: 65 }, () => '10.0.0.1').join(',');
  expectIpCageError(() => xff(chain), 'IPCAGE_HEADER_ENTRIES_EXCEEDED');
});

test('custom maxEntries is enforced', () => {
  expectIpCageError(() => xff('10.0.0.1,10.0.0.2,10.0.0.3', { maxEntries: 2 }), 'IPCAGE_HEADER_ENTRIES_EXCEEDED');
});

test('extraction report and chain are immutable', () => {
  const result = xff('198.51.100.8, 10.0.0.4');
  assert.equal(Object.isFrozen(result), true);
  assert.equal(Object.isFrozen(result.chain), true);
  assert.throws(() => { result.ip = '127.0.0.1'; }, TypeError);
});
