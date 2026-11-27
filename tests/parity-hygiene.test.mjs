import test from 'node:test';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { spawnSync } from 'node:child_process';
import { assert, repoFiles, repoJson, repoRoot, repoText } from './helpers.mjs';
import ipcage, {
  CODE,
  IPCAGE_ERROR_CODES,
  IPCAGE_VERSION,
  IpCageError,
  checkIp,
  classifyIp,
  createCidrSet,
  createIpPolicy,
  detectAmbiguousIpv4,
  extractClientIp,
  parseIp
} from '../src/index.mjs';

const require = createRequire(import.meta.url);
const cjs = require('../cjs/index.cjs');
const packageJson = repoJson('package.json');

test('ESM public API exposes stable version and immutable objects', () => {
  assert.equal(IPCAGE_VERSION, '1.0.0');
  assert.equal(Object.isFrozen(IPCAGE_ERROR_CODES), true);
  assert.equal(Object.isFrozen(CODE), true);
  assert.equal(Object.isFrozen(ipcage), true);
  for (const name of ['parseIp', 'classifyIp', 'createCidrSet', 'createIpPolicy', 'checkIp', 'extractClientIp']) assert.equal(typeof ipcage[name], 'function', name);
});

test('all error codes use the IPCAGE prefix and are numerous', () => {
  assert.ok(Object.keys(IPCAGE_ERROR_CODES).length >= 55);
  for (const value of Object.values(IPCAGE_ERROR_CODES)) assert.ok(value.startsWith('IPCAGE_'));
});

test('IpCageError serializes stable typed diagnostic fields', () => {
  const error = new IpCageError('IPCAGE_INVALID_INPUT', 'bad input', { position: 3, limit: 8 });
  const json = error.toJSON();
  assert.equal(json.name, 'IpCageError');
  assert.equal(json.code, 'IPCAGE_INVALID_INPUT');
  assert.equal(json.position, 3);
  assert.equal(json.limit, 8);
});

const parityInputs = [
  '8.8.8.8',
  '127.0.0.1',
  '10.0.0.1',
  '169.254.169.254',
  '::1',
  '::ffff:127.0.0.1',
  '::ffff:169.254.169.254',
  '64:ff9b::a9fe:a9fe',
  '2002:a9fe:a9fe::1',
  'fe80::5efe:a9fe:a9fe',
  '2001:db8::1',
  'fc00::1',
  'not-an-ip'
];

for (const [index, input] of parityInputs.entries()) {
  test('CJS and ESM classification parity ' + index, () => {
    const esm = classifyIp(input);
    const common = cjs.classifyIp(input);
    assert.deepEqual(JSON.parse(JSON.stringify(common)), JSON.parse(JSON.stringify(esm)));
  });
}

for (const [index, input] of parityInputs.entries()) {
  test('CJS and ESM policy parity ' + index, () => {
    const policy = { allowTunnels: false };
    assert.equal(cjs.checkIp(input, policy).allowed, checkIp(input, policy).allowed);
    assert.equal(cjs.checkIp(input, policy).reason, checkIp(input, policy).reason);
  });
}

for (const input of parityInputs.filter((item) => item !== 'not-an-ip')) {
  test('CJS and ESM parser canonical parity ' + input, () => {
    assert.equal(cjs.parseIp(input).canonical, parseIp(input).canonical);
    assert.equal(cjs.parseIp(input).integerString, parseIp(input).integerString);
  });
}

test('CJS default export and named exports are consistent', () => {
  assert.equal(cjs.default.parseIp, cjs.parseIp);
  assert.equal(cjs.default.IPCAGE_VERSION, IPCAGE_VERSION);
  assert.equal(typeof cjs.extractClientIp, 'function');
});

test('CJS ambiguity and extraction parity', () => {
  assert.equal(cjs.detectAmbiguousIpv4('0177.0.0.1').normalizedIpv4, detectAmbiguousIpv4('0177.0.0.1').normalizedIpv4);
  const headers = { 'x-forwarded-for': '198.51.100.8, 10.0.0.4' };
  const options = { remoteAddress: '10.0.0.2', trustedProxies: ['10.0.0.0/8'] };
  assert.equal(cjs.extractClientIp(headers, options).ip, extractClientIp(headers, options).ip);
});

test('generated CJS build is current', () => {
  const result = spawnSync(process.execPath, [path.join(repoRoot, 'scripts', 'build-cjs.mjs'), '--check'], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr + result.stdout);
});

test('package metadata is exact', () => {
  assert.equal(packageJson.name, 'ipcage');
  assert.equal(packageJson.version, '1.0.0');
  assert.equal(packageJson.license, 'MIT');
  assert.equal(packageJson.author, 'draarivpatel-ui');
  assert.equal(packageJson.engines.node, '>=18.0.0');
  assert.equal(packageJson.sideEffects, false);
});

test('package has zero runtime and development dependencies', () => {
  assert.deepEqual(packageJson.dependencies, {});
  assert.deepEqual(packageJson.devDependencies, {});
});

test('package export map exposes ESM CJS types and CLI', () => {
  assert.equal(packageJson.exports['.'].import, './src/index.mjs');
  assert.equal(packageJson.exports['.'].require, './cjs/index.cjs');
  assert.equal(packageJson.exports['.'].types, './types/index.d.ts');
  assert.equal(packageJson.bin.ipcage, 'bin/ipcage.mjs');
});

test('package file list includes runtime assets and excludes tests scripts and docs', () => {
  for (const entry of ['bin', 'src', 'cjs', 'types', 'examples', 'README.md', 'LICENSE']) assert.equal(packageJson.files.includes(entry), true, entry);
  for (const entry of ['tests', 'scripts', 'docs']) assert.equal(packageJson.files.includes(entry), false, entry);
});

test('required repository files exist', () => {
  for (const file of ['README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'CODE_OF_CONDUCT.md', 'CHANGELOG.md', 'LICENSE', '.gitattributes', '.github/workflows/ci.yml', 'docs/THREAT_MODEL.md']) {
    assert.equal(fs.existsSync(path.join(repoRoot, file)), true, file);
  }
});

test('POSIX executable bit is set on CLI outside Windows', () => {
  if (process.platform !== 'win32') {
    const mode = fs.statSync(path.join(repoRoot, 'bin', 'ipcage.mjs')).mode;
    assert.equal((mode & 0o111) !== 0, true);
  }
});

test('gitattributes enforces LF for required file families', () => {
  const text = repoText('.gitattributes');
  for (const line of ['.gitattributes text eol=lf', '.gitignore text eol=lf', 'LICENSE text eol=lf', '*.mjs text eol=lf', '*.cjs text eol=lf', '*.js text eol=lf', '*.ts text eol=lf', '*.d.ts text eol=lf', '*.json text eol=lf', '*.md text eol=lf', '*.yml text eol=lf', '*.yaml text eol=lf']) assert.equal(text.includes(line), true, line);
});

test('CI tests Linux and Windows across four Node versions', () => {
  const ci = repoText('.github/workflows/ci.yml');
  assert.equal(ci.includes('os: [ubuntu-24.04, windows-latest]'), true);
  assert.equal(ci.includes('node: [18, 20, 22, 24]'), true);
});

test('CI runs tests CJS types smoke and pack verification', () => {
  const ci = repoText('.github/workflows/ci.yml');
  for (const command of ['npm test', 'node scripts/build-cjs.mjs --check', 'node scripts/check-types.mjs', 'node scripts/cli-smoke.mjs', 'npm pack --dry-run']) assert.equal(ci.includes(command), true, command);
});

test('test runner enumerates tests with readdirSync rather than shell globs', () => {
  const runner = repoText('scripts/run-tests.mjs');
  assert.equal(runner.includes('fs.readdirSync'), true);
  assert.equal(runner.includes('*.test.mjs'), false);
});

test('CJS build carries generated marker', () => {
  assert.equal(repoText('cjs/index.cjs').includes('Generated by scripts/build-cjs.mjs'), true);
});

test('types declare the public API without any', () => {
  const text = repoText('types/index.d.ts');
  assert.equal(/\bany\b/u.test(text), false);
  for (const name of ['parseIp', 'classifyIp', 'isPublicIp', 'detectAmbiguousIpv4', 'parseCidr', 'createCidrSet', 'createIpPolicy', 'checkIp', 'extractClientIp', 'unwrapIpv6Tunnel']) {
    assert.equal(text.includes('function ' + name + '('), true, name);
  }
});

test('types declare every runtime error code', () => {
  const text = repoText('types/index.d.ts');
  for (const key of Object.keys(IPCAGE_ERROR_CODES)) {
    assert.equal(text.includes('readonly ' + key + ':'), true, key);
    assert.equal(text.includes("'" + IPCAGE_ERROR_CODES[key] + "'"), true, key);
  }
});

test('strict TypeScript declaration fixture passes', () => {
  const result = spawnSync(process.execPath, [path.join(repoRoot, 'scripts', 'check-types.mjs')], { cwd: repoRoot, encoding: 'utf8', timeout: 120000 });
  assert.equal(result.status, 0, result.stdout + result.stderr);
});

test('MIT license copyright is correct', () => {
  assert.equal(repoText('LICENSE').includes('Copyright (c) 2026 draarivpatel-ui'), true);
});

test('repository files contain no em dash or en dash', () => {
  const em = String.fromCharCode(0x2014);
  const en = String.fromCharCode(0x2013);
  for (const file of repoFiles()) {
    const text = fs.readFileSync(file, 'utf8');
    assert.equal(text.includes(em) || text.includes(en), false, path.relative(repoRoot, file));
  }
});

test('repository files contain no local absolute user paths', () => {
  const marker = '/' + 'Users' + '/';
  for (const file of repoFiles()) {
    const text = fs.readFileSync(file, 'utf8');
    assert.equal(text.includes(marker), false, path.relative(repoRoot, file));
  }
});

test('source has no external package imports', () => {
  for (const file of fs.readdirSync(path.join(repoRoot, 'src')).filter((name) => name.endsWith('.mjs'))) {
    const text = fs.readFileSync(path.join(repoRoot, 'src', file), 'utf8');
    const imports = Array.from(text.matchAll(/from\s+['"]([^'"]+)['"]/gu), (match) => match[1]);
    for (const specifier of imports) assert.equal(specifier.startsWith('./'), true, file + ': ' + specifier);
  }
});

test('README documents offline boundary threat model and strict forms', () => {
  const text = repoText('README.md');
  for (const phrase of ['does not perform network lookups', 'Out of scope', '2130706433', '0177.0.0.1', '::ffff:127.0.0.1', 'Deny CIDRs always override allow CIDRs']) assert.equal(text.includes(phrase), true, phrase);
});

test('SECURITY CONTRIBUTING and CHANGELOG cover required process', () => {
  assert.equal(repoText('SECURITY.md').includes('private GitHub Security Advisory'), true);
  assert.equal(repoText('CONTRIBUTING.md').includes('zero-dependency'), true);
  assert.equal(repoText('CHANGELOG.md').includes('## 1.0.0'), true);
});

test('gitignore excludes package tarballs and dependencies', () => {
  const text = repoText('.gitignore');
  assert.equal(text.includes('node_modules/'), true);
  assert.equal(text.includes('*.tgz'), true);
});

test('no package tarball or node_modules directory is present', () => {
  assert.equal(repoFiles().some((file) => file.endsWith('.tgz')), false);
  assert.equal(fs.existsSync(path.join(repoRoot, 'node_modules')), false);
});

test('examples parse as valid JavaScript', () => {
  for (const file of fs.readdirSync(path.join(repoRoot, 'examples')).filter((name) => name.endsWith('.mjs'))) {
    const result = spawnSync(process.execPath, ['--check', path.join(repoRoot, 'examples', file)], { encoding: 'utf8' });
    assert.equal(result.status, 0, file);
  }
});

test('policy and CIDR objects are immutable end to end', () => {
  const policy = createIpPolicy({ denyCidrs: ['8.8.8.8/32'] });
  assert.equal(Object.isFrozen(policy), true);
  assert.equal(Object.isFrozen(policy.allowCidrSet), true);
  assert.equal(Object.isFrozen(policy.denyCidrSet), true);
  const set = createCidrSet(['127.0.0.0/8']);
  assert.equal(Object.isFrozen(set), true);
  assert.equal(Object.isFrozen(set.cidrs), true);
});
