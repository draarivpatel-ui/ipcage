import test from 'node:test';
import { assert, expectIpCageError, runCli } from './helpers.mjs';
import {
  checkIp,
  classifyIp,
  createCidrSet,
  createIpPolicy,
  extractClientIp,
  parseIp
} from '../src/index.mjs';

test('NAT64 local-use ambiguous layout cannot hide metadata behind a public decoding', () => {
  const input = '64:ff9b:1:808:8:800:a9fe:a9fe';
  const parsed = parseIp(input);
  assert.equal(parsed.tunnel.type, 'nat64-local');
  assert.equal(parsed.tunnel.embeddedIpv4, '169.254.169.254');
  assert.ok(parsed.tunnel.embeddedIpv4Candidates.includes('169.254.169.254'));

  const report = classifyIp(input);
  assert.equal(report.scope, 'metadata');
  assert.equal(report.isMetadata, true);
  assert.equal(report.isPublic, false);
  assert.equal(report.embeddedIpv4, '169.254.169.254');

  const decision = checkIp(input, createIpPolicy({ allowTunnels: true }));
  assert.equal(decision.allowed, false);
  assert.equal(decision.reason, 'scope-metadata');
});

test('NAT64 local-use low 32 bit metadata and loopback layouts are not missed', () => {
  assert.equal(classifyIp('64:ff9b:1::a9fe:a9fe').scope, 'metadata');
  assert.equal(classifyIp('64:ff9b:1::7f00:1').scope, 'loopback');
});

test('NAT64 local-use RFC 6052 slash 48 extraction remains supported', () => {
  const input = '64:ff9b:1:a9fe:a9:fe00::';
  const parsed = parseIp(input);
  assert.equal(parsed.tunnel.type, 'nat64-local');
  assert.equal(parsed.tunnel.embeddedIpv4, '169.254.169.254');
  assert.equal(classifyIp(input).scope, 'metadata');
});

test('NAT64 local-use explicit deny CIDR sees every plausible embedded target', () => {
  const input = '64:ff9b:1:808:8:800:a9fe:a9fe';
  const policy = createIpPolicy({
    allowTunnels: true,
    allowMetadata: true,
    denyCidrs: ['169.254.169.254/32']
  });
  const decision = checkIp(input, policy);
  assert.equal(decision.allowed, false);
  assert.equal(decision.reason, 'deny-cidr');
  assert.equal(createCidrSet(['169.254.169.254/32']).contains(input), true);
});

test('NAT64 local-use ambiguous private candidate still requires private permission', () => {
  const input = '64:ff9b:1:808:8:800:a00:1';
  const parsed = parseIp(input);
  assert.ok(parsed.tunnel.embeddedIpv4Candidates.includes('10.0.0.1'));
  const policy = createIpPolicy({ allowTunnels: true, allowMetadata: true });
  assert.equal(checkIp(input, policy).allowed, false);
});

test('reserved IPv6 space outside global unicast is not classified as public', () => {
  for (const input of ['::2:0:0:0:1', '::ffff:0:0:7f00:1', '64:ff9b:0:0:0:ffff:7f00:1', '4000::1', '6000::1', '8000::1', 'a000::1', 'c000::1', 'e000::1']) {
    const report = classifyIp(input);
    assert.equal(report.scope, 'reserved', input);
    assert.equal(report.isPublic, false, input);
    assert.equal(checkIp(input).allowed, false, input);
  }
});

test('specific IPv6 allocations inside reserved blocks keep their specific scope', () => {
  assert.equal(classifyIp('5f00::1').scope, 'protocol');
  assert.equal(classifyIp('fc00::1').scope, 'unique-local');
  assert.equal(classifyIp('fe80::1').scope, 'link-local');
  assert.equal(classifyIp('ff00::1').scope, 'multicast');
  assert.equal(classifyIp('64:ff9b::8.8.8.8').isTunnel, true);
});

test('IPv4 input matches an IPv4-mapped IPv6 CIDR vice versa', () => {
  const allMapped = createCidrSet(['::ffff:0:0/96']);
  assert.equal(allMapped.contains('127.0.0.1'), true);
  assert.equal(allMapped.contains('8.8.8.8'), true);

  const loopbackMapped = createCidrSet(['::ffff:127.0.0.0/120']);
  assert.equal(loopbackMapped.contains('127.0.0.1'), true);
  assert.equal(loopbackMapped.contains('127.0.1.1'), false);
  assert.equal(loopbackMapped.match('127.0.0.1').cidr, '::ffff:7f00:0/120');

  const exact = createCidrSet(['::ffff:127.0.0.1/128']);
  assert.equal(exact.contains('127.0.0.1'), true);
  assert.equal(exact.contains('127.0.0.2'), false);
});

test('family exact IPv4 match wins over an equivalent mapped IPv6 entry', () => {
  const set = createCidrSet(['::ffff:127.0.0.0/112', '127.0.0.0/16']);
  assert.equal(set.match('127.0.0.1').cidr, '127.0.0.0/16');
});

test('forwarding entries reject Unicode whitespace instead of trimming it', () => {
  const options = { remoteAddress: '10.0.0.2', trustedProxies: ['10.0.0.0/8'] };
  for (const value of ['\u00a0198.51.100.8, 10.0.0.4', '198.51.100.8\u00a0, 10.0.0.4', '198.51.100.8\u2007, 10.0.0.4', '198.51.100.8\u2028, 10.0.0.4']) {
    const result = extractClientIp({ 'x-forwarded-for': value }, options);
    assert.equal(result.ip, null, JSON.stringify(value));
    assert.equal(result.findings[0].code, 'IPCAGE_CLIENT_IP_INVALID');
  }
});

test('Forwarded rejects Unicode whitespace around a for value', () => {
  const result = extractClientIp(
    { forwarded: 'for=\u00a0198.51.100.8, for=10.0.0.4' },
    { remoteAddress: '10.0.0.2', trustedProxies: ['10.0.0.0/8'] }
  );
  assert.equal(result.ip, null);
  assert.equal(result.findings[0].code, 'IPCAGE_CLIENT_IP_INVALID');
});

test('Forwarded duplicate for parameters fail closed', () => {
  for (const header of ['for=198.51.100.8;for=127.0.0.1, for=10.0.0.4', 'for=198.51.100.8;FOR=127.0.0.1, for=10.0.0.4']) {
    const result = extractClientIp({ forwarded: header }, { remoteAddress: '10.0.0.2', trustedProxies: ['10.0.0.0/8'] });
    assert.equal(result.ip, null, header);
    assert.equal(result.findings[0].code, 'IPCAGE_CLIENT_IP_INVALID');
  }
});

test('Forwarded malformed quoted pairs and malformed parameters fail closed', () => {
  for (const header of ['for=198.51.100.8;proto="unterminated', 'for=198.51.100.8;=broken, for=10.0.0.4', 'for=198.51.100.8;broken, for=10.0.0.4']) {
    const result = extractClientIp({ forwarded: header }, { remoteAddress: '10.0.0.2', trustedProxies: ['10.0.0.0/8'] });
    assert.equal(result.ip, null, header);
    assert.equal(result.findings[0].code, 'IPCAGE_CLIENT_IP_INVALID');
  }
});

test('CLI stdin strips only the terminal newline and preserves hostile whitespace', () => {
  assert.equal(runCli(['parse'], '127.0.0.1\n').status, 0);
  assert.equal(runCli(['parse'], '127.0.0.1\r\n').status, 0);
  for (const input of [' 127.0.0.1\n', '127.0.0.1 \n', '\t127.0.0.1\r\n', '127.0.0.1\u00a0\n', '127.0.0.1\n\n']) {
    assert.equal(runCli(['parse'], input).status, 1, JSON.stringify(input));
  }
});

test('CLI stdin is byte capped instead of buffered without bound', () => {
  const result = runCli(['parse'], '9'.repeat(5000));
  assert.equal(result.status, 1);
  assert.match(result.stdout, /parse: invalid/);
  assert.match(result.stdout, /IPCAGE_INPUT_TOO_LONG/);
});

test('CLI JSON output neutralizes Unicode line separators', () => {
  for (const character of ['\u2028', '\u2029']) {
    const result = runCli(['parse', 'bad' + character + 'INJECTED', '--json']);
    assert.equal(result.status, 1);
    assert.equal(result.stdout.includes(character), false);
    assert.equal(result.stdout.includes('\\u2028') || result.stdout.includes('\\u2029') || result.stdout.includes('\ufffd'), true);
  }
});

test('extractClientIp bounds repeated header fields before creating a combined string', () => {
  const values = Array.from({ length: 128 }, () => 'x'.repeat(1024));
  expectIpCageError(
    () => extractClientIp({ 'x-forwarded-for': values }, { remoteAddress: '10.0.0.2', trustedProxies: ['10.0.0.0/8'], maxHeaderLength: 16384 }),
    'IPCAGE_HEADER_TOO_LONG'
  );
});
