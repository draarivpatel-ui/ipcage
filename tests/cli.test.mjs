import test from 'node:test';
import { assert, assertNoControlOutput, runCli } from './helpers.mjs';

function json(result) {
  return JSON.parse(result.stdout);
}

test('CLI help exits zero', () => {
  const result = runCli(['--help']);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /parse <ip>/);
  assert.match(result.stdout, /cidr-match/);
});

test('CLI version exits zero', () => {
  const result = runCli(['--version']);
  assert.equal(result.status, 0);
  assert.equal(result.stdout.trim(), 'ipcage 1.0.0');
});

const usageErrors = [
  [],
  ['bogus'],
  ['parse', '127.0.0.1', '--bogus'],
  ['parse', '127.0.0.1', '--allow-cidr'],
  ['match', '127.0.0.1'],
  ['parse', '1.1.1.1', '2.2.2.2']
];

for (const [index, args] of usageErrors.entries()) {
  test('CLI usage error exits two ' + index, () => {
    const result = runCli(args);
    assert.equal(result.status, 2);
    assertNoControlOutput(result.stderr);
  });
}

test('parse valid IPv4 exits zero and prints canonical output', () => {
  const result = runCli(['parse', '127.0.0.1']);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /canonical: 127\.0\.0\.1/);
  assert.match(result.stdout, /version: 4/);
});

test('parse valid IPv6 exits zero', () => {
  const result = runCli(['parse', '0:0:0:0:0:ffff:7f00:1']);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /canonical: ::ffff:127\.0\.0\.1/);
  assert.match(result.stdout, /tunnel: ipv4-mapped/);
});

test('parse invalid input exits one', () => {
  const result = runCli(['parse', '0177.0.0.1']);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /parse: invalid/);
  assert.match(result.stdout, /ambiguous: yes/);
});

test('parse JSON invalid includes ambiguity diagnostic', () => {
  const result = runCli(['parse', '2130706433', '--json']);
  assert.equal(result.status, 1);
  const report = json(result);
  assert.equal(report.valid, false);
  assert.equal(report.ambiguity.normalizedIpv4, '127.0.0.1');
});

test('parse overlong invalid input exits one rather than crashing as usage error', () => {
  const result = runCli(['parse', '9'.repeat(300)]);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /parse: invalid/);
});

test('parse accepts stdin', () => {
  const result = runCli(['parse'], '127.0.0.1');
  assert.equal(result.status, 0);
});

test('classify public exits zero', () => {
  const result = runCli(['classify', '8.8.8.8']);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /scope: public/);
});

const unsafeClassifications = [
  ['127.0.0.1', 'loopback'],
  ['10.0.0.1', 'private'],
  ['169.254.169.254', 'metadata'],
  ['169.254.1.1', 'link-local'],
  ['100.64.0.1', 'cgnat'],
  ['192.0.2.1', 'documentation'],
  ['::ffff:169.254.169.254', 'metadata'],
  ['64:ff9b::a9fe:a9fe', 'metadata']
];

for (const [ip, scope] of unsafeClassifications) {
  test('classify unsafe scope exits one ' + ip, () => {
    const result = runCli(['classify', ip]);
    assert.equal(result.status, 1);
    assert.match(result.stdout, new RegExp('scope: ' + scope));
  });
}

test('classify JSON parses and exposes booleans', () => {
  const result = runCli(['classify', '::ffff:169.254.169.254', '--json']);
  assert.equal(result.status, 1);
  const report = json(result);
  assert.equal(report.isMetadata, true);
  assert.equal(report.isTunnel, true);
  assert.equal(report.embeddedIpv4, '169.254.169.254');
});

test('check public exits zero', () => {
  const result = runCli(['check', '8.8.8.8']);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /allowed: yes/);
});

const deniedChecks = ['127.0.0.1', '10.0.0.1', '169.254.169.254', '::ffff:127.0.0.1', '64:ff9b::7f00:1', '192.0.2.1'];
for (const ip of deniedChecks) {
  test('check fail-closed target exits one ' + ip, () => {
    assert.equal(runCli(['check', ip]).status, 1);
  });
}

test('check allow-private permits private IPv4', () => {
  assert.equal(runCli(['check', '10.0.0.1', '--allow-private']).status, 0);
});

test('check allow-loopback permits loopback', () => {
  assert.equal(runCli(['check', '127.0.0.1', '--allow-loopback']).status, 0);
});

test('check allow-metadata permits exact metadata endpoint', () => {
  assert.equal(runCli(['check', '169.254.169.254', '--allow-metadata']).status, 0);
});

test('check deny CIDR blocks public IP', () => {
  const result = runCli(['check', '8.8.8.8', '--deny-cidr', '8.8.8.0/24']);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /reason: deny-cidr/);
});

test('check repeated deny CIDR flags are accepted', () => {
  assert.equal(runCli(['check', '8.8.8.8', '--deny-cidr', '1.1.1.1/32', '--deny-cidr', '8.8.8.8/32']).status, 1);
});

test('check equals-form CIDR flags are accepted', () => {
  assert.equal(runCli(['check', '8.8.8.8', '--deny-cidr=8.8.8.8/32']).status, 1);
});

test('check JSON decision parses', () => {
  const result = runCli(['check', '::ffff:169.254.169.254', '--json']);
  assert.equal(result.status, 1);
  const report = json(result);
  assert.equal(report.allowed, false);
  assert.equal(report.reason, 'tunnel-transition');
  assert.equal(report.classification.isMetadata, true);
});

test('match IPv4 CIDR exits zero', () => {
  const result = runCli(['match', '127.0.0.1', '127.0.0.0/8']);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /matched: yes/);
});

test('match IPv4-mapped IPv6 against IPv4 CIDR exits zero', () => {
  const result = runCli(['match', '::ffff:127.0.0.1', '127.0.0.0/8']);
  assert.equal(result.status, 0);
});

test('cidr-match alias works', () => {
  assert.equal(runCli(['cidr-match', '8.8.8.8', '8.8.8.0/24']).status, 0);
});

test('match no hit exits one', () => {
  assert.equal(runCli(['match', '8.8.8.8', '127.0.0.0/8']).status, 1);
});

test('match JSON parses hit object', () => {
  const result = runCli(['match', '10.1.2.3', '10.0.0.0/8', '--json']);
  assert.equal(result.status, 0);
  const report = json(result);
  assert.equal(report.matched, true);
  assert.equal(report.match.cidr, '10.0.0.0/8');
});

test('match invalid IP exits one not usage error', () => {
  assert.equal(runCli(['match', 'not-an-ip', '127.0.0.0/8']).status, 1);
});

test('match invalid CIDR exits two', () => {
  assert.equal(runCli(['match', '127.0.0.1', 'bad/8']).status, 2);
});

test('CLI stderr neutralizes control and bidi characters', () => {
  const result = runCli(['bogus\u202e']);
  assert.equal(result.status, 2);
  assertNoControlOutput(result.stderr);
});

test('CLI stdout uses plain multi-line output', () => {
  const result = runCli(['check', '8.8.8.8']);
  assert.equal(result.stdout.split('\n').length > 3, true);
  assertNoControlOutput(result.stdout);
});
