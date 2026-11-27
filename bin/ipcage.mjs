#!/usr/bin/env node

import {
  IPCAGE_VERSION,
  IpCageError,
  checkIp,
  classifyIp,
  createCidrSet,
  createIpPolicy,
  detectAmbiguousIpv4,
  parseIp
} from '../src/index.mjs';

const UNSAFE_OUTPUT = /[\u0000-\u0009\u000B-\u001F\u007F-\u009F\u00AD\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF\u2028\u2029]/gu;

function neutralize(text) {
  return String(text).replace(UNSAFE_OUTPUT, '\uFFFD');
}

function writeStderr(text) {
  process.stderr.write(neutralize(text) + '\n');
}

function usage() {
  return [
    'Usage: ipcage <command> [options] <ip> [cidr...]',
    '',
    'Commands:',
    '  parse <ip>                 Parse and canonicalize an IP literal',
    '  classify <ip>              Classify special-purpose and cloud metadata ranges',
    '  check <ip>                 Evaluate the fail-closed SSRF firewall policy',
    '  match <ip> <cidr...>       Test whether an IP matches any CIDR',
    '  cidr-match <ip> <cidr...>  Alias for match',
    '',
    'Options:',
    '  --json                     Emit machine-readable JSON',
    '  --allow-cidr <cidr>        Add a policy allow CIDR, repeatable',
    '  --deny-cidr <cidr>         Add a policy deny CIDR, repeatable',
    '  --allow-private            Allow RFC 1918 and unique-local addresses',
    '  --allow-loopback           Allow loopback addresses',
    '  --allow-link-local         Allow link-local addresses',
    '  --allow-cgnat              Allow shared carrier-grade NAT addresses',
    '  --allow-tunnels            Allow IPv6 transition tunnels after embedded-IP policy checks',
    '  --allow-metadata           Allow cloud metadata addresses',
    '  --allow-ambiguous-ipv4     Parse legacy IPv4 forms explicitly, disabled by default',
    '  --allow-zone-ids           Parse IPv6 zone identifiers explicitly, disabled by default',
    '  --version                  Print version',
    '  --help                     Print help',
    '',
    'Exit codes: 0 means allowed or matched, 1 means blocked, unsafe, invalid, or unmatched, 2 means CLI usage error.'
  ].join('\n');
}

function parseArgs(argv) {
  const flags = new Set();
  const values = new Map();
  const positional = [];
  let afterDoubleDash = false;
  const valueFlags = new Set(['--allow-cidr', '--deny-cidr']);
  const booleanFlags = new Set([
    '--json',
    '--allow-private',
    '--allow-loopback',
    '--allow-link-local',
    '--allow-cgnat',
    '--allow-tunnels',
    '--allow-metadata',
    '--allow-documentation',
    '--allow-benchmark',
    '--allow-multicast',
    '--allow-reserved',
    '--allow-unspecified',
    '--allow-broadcast',
    '--allow-protocol',
    '--allow-discard',
    '--allow-ambiguous-ipv4',
    '--allow-zone-ids',
    '--help',
    '--version'
  ]);
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (afterDoubleDash) {
      positional.push(arg);
      continue;
    }
    if (arg === '--') {
      afterDoubleDash = true;
      continue;
    }
    const equal = arg.startsWith('--') ? arg.indexOf('=') : -1;
    const name = equal === -1 ? arg : arg.slice(0, equal);
    if (valueFlags.has(name)) {
      const value = equal === -1 ? argv[index + 1] : arg.slice(equal + 1);
      if (value === undefined || value.length === 0) return { error: 'missing value for ' + name };
      if (equal === -1) index += 1;
      if (!values.has(name)) values.set(name, []);
      values.get(name).push(value);
      continue;
    }
    if (booleanFlags.has(name) && equal === -1) {
      flags.add(name);
      continue;
    }
    if (arg.startsWith('--')) return { error: 'unknown option ' + name };
    positional.push(arg);
  }
  return { flags, values, positional, error: null };
}

const STDIN_BYTE_LIMIT = 4096;

async function readStdin() {
  const chunks = [];
  let total = 0;
  let tooLong = false;
  for await (const chunk of process.stdin) {
    const buffer = Buffer.from(chunk);
    total += buffer.length;
    if (total > STDIN_BYTE_LIMIT) {
      tooLong = true;
    } else if (!tooLong) {
      chunks.push(buffer);
    }
  }
  if (tooLong) return '0'.repeat(STDIN_BYTE_LIMIT + 1);
  let text = Buffer.concat(chunks).toString('utf8');
  if (text.endsWith('\n')) {
    text = text.slice(0, -1);
    if (text.endsWith('\r')) text = text.slice(0, -1);
  }
  return text;
}

function jsonReplacer(key, value) {
  return typeof value === 'bigint' ? value.toString(10) : value;
}

function emit(report, json, humanLines, status) {
  if (json) {
    process.stdout.write(neutralize(JSON.stringify(report, jsonReplacer, 2)) + '\n');
  } else {
    process.stdout.write(neutralize(humanLines.join('\n')) + '\n');
  }
  return status;
}

function parseFailure(error, input, json, kind) {
  const report = {
    valid: false,
    input,
    error: error instanceof IpCageError ? error.toJSON() : { code: 'IPCAGE_INVALID_INPUT', message: 'invalid input' }
  };
  return emit(report, json, [kind + ': invalid', report.error.code], 1);
}

function printableParsed(parsed) {
  return {
    valid: true,
    version: parsed.version,
    canonical: parsed.canonical,
    integer: parsed.integerString,
    bracketed: parsed.bracketed,
    zone: parsed.zone,
    embeddedIpv4: parsed.embeddedIpv4,
    tunnel: parsed.tunnel
  };
}

function camelFlag(flag) {
  return flag.slice(2).replace(/-([a-z])/g, (whole, letter) => letter.toUpperCase());
}

function parseOptionsFromFlags(flags) {
  return {
    allowAmbiguousIpv4: flags.has('--allow-ambiguous-ipv4'),
    allowZoneIds: flags.has('--allow-zone-ids')
  };
}

function policyFromFlags(flags, values) {
  const options = {
    allowCidrs: values.get('--allow-cidr') || [],
    denyCidrs: values.get('--deny-cidr') || []
  };
  for (const flag of flags) {
    if (!flag.startsWith('--allow-') && !flag.startsWith('--deny-')) continue;
    if (flag === '--allow-cidr' || flag === '--deny-cidr' || flag === '--allow-ambiguous-ipv4') continue;
    const key = camelFlag(flag);
    if ([
      'allowPrivate',
      'allowLoopback',
      'allowLinkLocal',
      'allowCgnat',
      'allowTunnels',
      'allowMetadata',
      'allowDocumentation',
      'allowBenchmark',
      'allowMulticast',
      'allowReserved',
      'allowUnspecified',
      'allowBroadcast',
      'allowProtocol',
      'allowDiscard'
    ].includes(key)) options[key] = true;
  }
  return createIpPolicy(options);
}


async function singleInput(positional) {
  if (positional.length > 1) return { error: 'expected exactly one IP argument' };
  if (positional.length === 0 || positional[0] === '-') return { input: await readStdin() };
  return { input: positional[0] };
}

function emitParsed(input, json, options) {
  try {
    const parsed = parseIp(input, options);
    const report = printableParsed(parsed);
    return emit(report, json, [
      'valid: yes',
      'version: ' + parsed.version,
      'canonical: ' + parsed.canonical,
      'tunnel: ' + (parsed.tunnel ? parsed.tunnel.type : 'none')
    ], 0);
  } catch (error) {
    if (!input.includes(':') && error instanceof IpCageError) {
      let ambiguity = null;
      try {
        ambiguity = detectAmbiguousIpv4(input);
      } catch {
        ambiguity = null;
      }
      const report = {
        valid: false,
        input,
        error: error.toJSON(),
        ambiguity
      };
      return emit(report, json, ['parse: invalid', error.code, 'ambiguous: ' + (ambiguity === null ? 'unknown' : ambiguity.ambiguous ? 'yes' : 'no')], 1);
    }
    return parseFailure(error, input, json, 'parse');
  }
}

async function main() {
  const argv = process.argv.slice(2);
  const command = argv.shift();
  const parsedArgs = parseArgs(argv);
  if (parsedArgs.error) {
    writeStderr(parsedArgs.error + '\n' + usage());
    return 2;
  }
  const flags = parsedArgs.flags;
  if (flags.has('--help') || command === 'help' || command === '--help') {
    process.stdout.write(usage() + '\n');
    return 0;
  }
  if (flags.has('--version') || command === '--version') {
    process.stdout.write('ipcage ' + IPCAGE_VERSION + '\n');
    return 0;
  }
  if (!command) {
    writeStderr('missing command\n' + usage());
    return 2;
  }
  const json = flags.has('--json');
  const options = parseOptionsFromFlags(flags);

  if (command === 'parse') {
    const result = await singleInput(parsedArgs.positional);
    if (result.error || !result.input) {
      writeStderr((result.error || 'parse requires an IP literal') + '\n' + usage());
      return 2;
    }
    return emitParsed(result.input, json, options);
  }

  if (command === 'classify') {
    const result = await singleInput(parsedArgs.positional);
    if (result.error || !result.input) {
      writeStderr((result.error || 'classify requires an IP literal') + '\n' + usage());
      return 2;
    }
    const report = classifyIp(result.input, options);
    const status = report.valid && report.isPublic ? 0 : 1;
    return emit(report, json, [
      'valid: ' + (report.valid ? 'yes' : 'no'),
      'canonical: ' + (report.canonical || 'none'),
      'scope: ' + report.scope,
      'public: ' + (report.isPublic ? 'yes' : 'no'),
      'private: ' + (report.isPrivate ? 'yes' : 'no'),
      'metadata: ' + (report.isMetadata ? 'yes' : 'no'),
      'tunnel: ' + (report.isTunnel ? 'yes' : 'no')
    ], status);
  }

  if (command === 'check') {
    const result = await singleInput(parsedArgs.positional);
    if (result.error || !result.input) {
      writeStderr((result.error || 'check requires an IP literal') + '\n' + usage());
      return 2;
    }
    let policy;
    try {
      policy = policyFromFlags(flags, parsedArgs.values);
    } catch (error) {
      writeStderr((error instanceof IpCageError ? error.message : 'invalid policy options') + '\n' + usage());
      return 2;
    }
    const report = checkIp(result.input, policy);
    return emit(report, json, [
      'allowed: ' + (report.allowed ? 'yes' : 'no'),
      'action: ' + report.action,
      'reason: ' + report.reason,
      'canonical: ' + (report.classification.canonical || 'none'),
      'scope: ' + report.classification.scope
    ], report.allowed ? 0 : 1);
  }

  if (command === 'match' || command === 'cidr-match') {
    if (parsedArgs.positional.length < 2) {
      writeStderr(command + ' requires an IP and at least one CIDR\n' + usage());
      return 2;
    }
    const input = parsedArgs.positional[0];
    const cidrInput = parsedArgs.positional.slice(1);
    let set;
    try {
      set = createCidrSet(cidrInput);
    } catch (error) {
      writeStderr((error instanceof IpCageError ? error.message : 'invalid CIDR input') + '\n' + usage());
      return 2;
    }
    try {
      parseIp(input, options);
    } catch (error) {
      return parseFailure(error, input, json, 'match');
    }
    const hit = set.match(input, options);
    const report = {
      input,
      matched: hit !== null,
      match: hit,
      cidrs: set.cidrs
    };
    return emit(report, json, [
      'matched: ' + (hit ? 'yes' : 'no'),
      'cidr: ' + (hit ? hit.cidr : 'none')
    ], hit ? 0 : 1);
  }

  writeStderr('unknown command ' + command + '\n' + usage());
  return 2;
}

try {
  process.exitCode = await main();
} catch (error) {
  if (error instanceof IpCageError) writeStderr(error.code + ' ' + error.reason);
  else writeStderr(error && error.message ? error.message : 'command failed');
  process.exitCode = 2;
}
