import test from 'node:test';
import { assert, expectIpCageError } from './helpers.mjs';
import { detectAmbiguousIpv4, parseIp, parseIpv4 } from '../src/index.mjs';

const validAddresses = [
  '0.0.0.0',
  '0.0.0.1',
  '0.0.0.255',
  '1.2.3.4',
  '8.8.8.8',
  '9.255.0.12',
  '10.0.0.1',
  '10.255.255.255',
  '100.64.0.0',
  '100.127.255.255',
  '127.0.0.1',
  '127.255.255.255',
  '169.254.169.254',
  '172.16.0.1',
  '172.31.255.255',
  '192.0.2.1',
  '192.168.0.1',
  '192.168.255.255',
  '198.18.0.1',
  '198.19.255.255',
  '203.0.113.9',
  '223.255.255.255',
  '224.0.0.1',
  '239.255.255.255',
  '240.0.0.1',
  '250.1.2.3',
  '255.255.255.255'
];

for (const input of validAddresses) {
  test('valid canonical IPv4 parses exactly ' + input, () => {
    const parsed = parseIpv4(input);
    assert.equal(parsed.valid, true);
    assert.equal(parsed.version, 4);
    assert.equal(parsed.canonical, input);
    assert.equal(parsed.parts.join('.'), input);
    assert.equal(parsed.bytes.length, 4);
    assert.equal(parsed.integer >= 0n, true);
    assert.equal(parsed.integer <= 0xffffffffn, true);
    assert.equal(Object.isFrozen(parsed), true);
  });
}

test('IPv4 integer values use exact 32 bit arithmetic', () => {
  assert.equal(parseIpv4('0.0.0.0').integer, 0n);
  assert.equal(parseIpv4('0.0.0.1').integer, 1n);
  assert.equal(parseIpv4('127.0.0.1').integer, 2130706433n);
  assert.equal(parseIpv4('255.255.255.255').integer, 4294967295n);
});

const strictRejections = [
  ['0177.0.0.1', 'IPCAGE_IPV4_OCTAL'],
  ['0x7f.0.0.1', 'IPCAGE_IPV4_HEX'],
  ['0X7F.0.0.1', 'IPCAGE_IPV4_HEX'],
  ['2130706433', 'IPCAGE_IPV4_DECIMAL_INTEGER'],
  ['0x7f000001', 'IPCAGE_IPV4_HEX'],
  ['0X7F000001', 'IPCAGE_IPV4_HEX'],
  ['017700000001', 'IPCAGE_IPV4_OCTAL'],
  ['127.1', 'IPCAGE_IPV4_SHORTHAND'],
  ['127.0.1', 'IPCAGE_IPV4_SHORTHAND'],
  ['1.2.3', 'IPCAGE_IPV4_SHORTHAND'],
  ['1.2', 'IPCAGE_IPV4_SHORTHAND'],
  ['010.0.0.1', 'IPCAGE_IPV4_OCTAL'],
  ['09.0.0.1', 'IPCAGE_IPV4_LEADING_ZERO'],
  ['00.0.0.1', 'IPCAGE_IPV4_OCTAL'],
  ['127.0.0.1.', 'IPCAGE_IPV4_TRAILING_DOT'],
  ['256.0.0.1', 'IPCAGE_IPV4_OVERFLOW'],
  ['999.0.0.1', 'IPCAGE_IPV4_OVERFLOW'],
  ['1.2.3.256', 'IPCAGE_IPV4_OVERFLOW'],
  ['1.2.3.9999', 'IPCAGE_IPV4_OVERFLOW'],
  ['127.0.0.1%eth0', 'IPCAGE_IPV4_ZONE_ID'],
  ['127.0.0.01', 'IPCAGE_IPV4_OCTAL'],
  ['127.0.00.1', 'IPCAGE_IPV4_OCTAL'],
  ['127.00.0.1', 'IPCAGE_IPV4_OCTAL'],
  ['+127.0.0.1', 'IPCAGE_INVALID_IPV4'],
  ['-1.0.0.1', 'IPCAGE_INVALID_IPV4'],
  ['1..2.3', 'IPCAGE_INVALID_IPV4'],
  ['.1.2.3', 'IPCAGE_INVALID_IPV4'],
  ['1.2.3.4.5', 'IPCAGE_INVALID_IPV4'],
  ['a.b.c.d', 'IPCAGE_INVALID_IPV4'],
  ['1_2.0.0.1', 'IPCAGE_INVALID_IPV4']
];

for (const [input, code] of strictRejections) {
  test('strict IPv4 rejects parser differential ' + input + ' with ' + code, () => {
    expectIpCageError(() => parseIpv4(input), code);
  });
}

const whitespaceInputs = [
  ' 127.0.0.1',
  '127.0.0.1 ',
  '127.0.0.1\t',
  '127.0.0.\n1',
  '127.0.0.\r1',
  '127.0.0.\u000b1',
  '127.0.0.\u000c1',
  '127.0.0.\u00a01'
];

for (const input of whitespaceInputs) {
  test('IPv4 whitespace is rejected ' + JSON.stringify(input), () => {
    assert.throws(() => parseIp(input), (error) => error && ['IPCAGE_WHITESPACE', 'IPCAGE_CONTROL_CHARACTER'].includes(error.code));
  });
}

const hiddenInputs = [
  ['127.0.0.1\u0000', 'IPCAGE_CONTROL_CHARACTER'],
  ['127.0.0.1\u0001', 'IPCAGE_CONTROL_CHARACTER'],
  ['127.0.0.1\u001f', 'IPCAGE_CONTROL_CHARACTER'],
  ['127.0.0.1\u007f', 'IPCAGE_CONTROL_CHARACTER'],
  ['127.0.0.1\u0080', 'IPCAGE_CONTROL_CHARACTER'],
  ['127.0.0.1\u009f', 'IPCAGE_CONTROL_CHARACTER'],
  ['127.0.0.1\u200e', 'IPCAGE_BIDI_CONTROL'],
  ['127.0.0.1\u200f', 'IPCAGE_BIDI_CONTROL'],
  ['127.0.0.1\u202a', 'IPCAGE_BIDI_CONTROL'],
  ['127.0.0.1\u202e', 'IPCAGE_BIDI_CONTROL'],
  ['127.0.0.1\u2066', 'IPCAGE_BIDI_CONTROL'],
  ['127.0.0.1\u2069', 'IPCAGE_BIDI_CONTROL'],
  ['127.0.0.1\ufeff', 'IPCAGE_BIDI_CONTROL'],
  ['127.0.0.1\u00ad', 'IPCAGE_BIDI_CONTROL']
];

for (const [input, code] of hiddenInputs) {
  test('IPv4 hidden and control characters are rejected ' + code, () => {
    expectIpCageError(() => parseIp(input), code);
  });
}

const ambiguousCases = [
  ['2130706433', '127.0.0.1', 'decimal-integer', 'IPCAGE_IPV4_DECIMAL_INTEGER'],
  ['0x7f000001', '127.0.0.1', 'hexadecimal-integer', 'IPCAGE_IPV4_HEX'],
  ['017700000001', '127.0.0.1', 'octal-integer', 'IPCAGE_IPV4_OCTAL'],
  ['0x7f.0.0.1', '127.0.0.1', 'hexadecimal', 'IPCAGE_IPV4_HEX'],
  ['0177.0.0.1', '127.0.0.1', 'octal', 'IPCAGE_IPV4_OCTAL'],
  ['127.1', '127.0.0.1', 'shorthand', 'IPCAGE_IPV4_SHORTHAND'],
  ['127.0.1', '127.0.0.1', 'shorthand', 'IPCAGE_IPV4_SHORTHAND'],
  ['1.2.3', '1.2.0.3', 'shorthand', 'IPCAGE_IPV4_SHORTHAND'],
  ['1.2', '1.0.0.2', 'shorthand', 'IPCAGE_IPV4_SHORTHAND'],
  ['010.0.0.1', '8.0.0.1', 'octal', 'IPCAGE_IPV4_OCTAL'],
  ['09.0.0.1', '9.0.0.1', 'leading-zero', 'IPCAGE_IPV4_LEADING_ZERO'],
  ['0xff.0.0.1', '255.0.0.1', 'hexadecimal', 'IPCAGE_IPV4_HEX'],
  ['0x10.0.0.1', '16.0.0.1', 'hexadecimal', 'IPCAGE_IPV4_HEX'],
  ['127.0.0.1.', '127.0.0.1', 'trailing-dot', 'IPCAGE_IPV4_TRAILING_DOT'],
  ['256.0.0.1', '0.0.0.1', 'overflow', 'IPCAGE_IPV4_OVERFLOW'],
  ['4294967296', '0.0.0.0', 'overflow', 'IPCAGE_IPV4_OVERFLOW'],
  ['-1', '255.255.255.255', 'signed-decimal', 'IPCAGE_IPV4_DECIMAL_INTEGER'],
  ['+2130706433', '127.0.0.1', 'signed-decimal', 'IPCAGE_IPV4_DECIMAL_INTEGER'],
  [' 127.0.0.1', '127.0.0.1', 'whitespace', 'IPCAGE_WHITESPACE'],
  ['127.0.0.1%eth0', '127.0.0.1', 'zone-id', 'IPCAGE_IPV4_ZONE_ID']
];

for (const [input, normalized, form, code] of ambiguousCases) {
  test('ambiguity diagnostic normalizes and labels ' + input, () => {
    const report = detectAmbiguousIpv4(input);
    assert.equal(report.strictValid, false);
    assert.equal(report.valid, true);
    assert.equal(report.ambiguous, true);
    assert.equal(report.normalizedIpv4, normalized);
    assert.equal(report.canonical, normalized);
    assert.equal(report.forms.includes(form), true, report.forms.join(','));
    assert.equal(report.findings.some((finding) => finding.code === code), true, code);
    assert.equal(Object.isFrozen(report), true);
    assert.equal(Object.isFrozen(report.forms), true);
    assert.equal(Object.isFrozen(report.findings), true);
  });
}

for (const input of validAddresses.slice(0, 12)) {
  test('ambiguity diagnostic marks canonical IPv4 strict ' + input, () => {
    const report = detectAmbiguousIpv4(input);
    assert.equal(report.valid, true);
    assert.equal(report.strictValid, true);
    assert.equal(report.ambiguous, false);
    assert.equal(report.canonical, input);
    assert.deepEqual(report.forms, ['canonical-dotted-decimal']);
  });
}

test('ambiguous IPv4 compatibility mode is explicit opt-in', () => {
  expectIpCageError(() => parseIp('0177.0.0.1'), 'IPCAGE_IPV4_OCTAL');
  assert.equal(parseIp('0177.0.0.1', { allowAmbiguousIpv4: true }).canonical, '127.0.0.1');
  assert.equal(parseIp('127.1', { allowAmbiguousIpv4: true }).canonical, '127.0.0.1');
});

test('ambiguous compatibility still rejects control characters whitespace and zone identifiers', () => {
  for (const input of ['127.1 ', ' 127.1', '127.1%eth0', '127.1\u0000', '127.1\u202e']) {
    assert.throws(() => parseIp(input, { allowAmbiguousIpv4: true }), (error) => error && error.name === 'IpCageError');
  }
});

const invalidOptionSets = [
  { unknown: true },
  { maxInputLength: true },
  { maxInputLength: 0 },
  { maxInputLength: 1.5 },
  { maxInputLength: 5000 },
  { allowAmbiguousIpv4: 1 },
  { allowZoneIds: 'yes' },
  []
];

for (const [index, options] of invalidOptionSets.entries()) {
  test('parse options are strictly validated ' + index, () => {
    expectIpCageError(() => parseIp('127.0.0.1', options), 'IPCAGE_INVALID_OPTIONS');
  });
}

test('IPv4 parsed output is deeply immutable', () => {
  const parsed = parseIpv4('127.0.0.1');
  assert.throws(() => { parsed.canonical = '8.8.8.8'; }, TypeError);
  assert.throws(() => { parsed.parts[0] = 8; }, TypeError);
  assert.throws(() => { parsed.bytes.push(9); }, TypeError);
});

test('nonstring IPv4 input is rejected', () => {
  for (const value of [null, undefined, 1, true, {}, []]) {
    expectIpCageError(() => parseIpv4(value), 'IPCAGE_INVALID_INPUT');
  }
});

test('overlong IPv4 input is rejected with configured limit', () => {
  expectIpCageError(() => parseIpv4('1'.repeat(256)), 'IPCAGE_INPUT_TOO_LONG');
  expectIpCageError(() => parseIpv4('1.1.1.1', { maxInputLength: 4 }), 'IPCAGE_INPUT_TOO_LONG');
});
