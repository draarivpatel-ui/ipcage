/* Strict IPv4 parsing plus explicit legacy parser-differential diagnostics. */

import { CODE, IpCageError, IPCAGE_SEVERITY } from './errors.mjs';
import {
  assertBoundedString,
  assertNoWhitespace,
  booleanOption,
  deepFreeze,
  firstUnsafeCharacter,
  hasUnpairedSurrogate,
  integerOption,
  validateOptionsObject
} from './utils.mjs';

const IPV4_BITS = 32;
const IPV4_DEFAULT_MAX_INPUT_LENGTH = 255;
const IPV4_OPTION_KEYS = Object.freeze(['maxInputLength', 'allowAmbiguousIpv4']);

function resolveIpv4Options(options, caller) {
  const source = validateOptionsObject(options, IPV4_OPTION_KEYS, caller);
  return Object.freeze({
    maxInputLength: integerOption(source, 'maxInputLength', IPV4_DEFAULT_MAX_INPUT_LENGTH, 1, 4096, caller),
    allowAmbiguousIpv4: booleanOption(source, 'allowAmbiguousIpv4', false, caller)
  });
}

export function ipv4PartsToBigInt(parts) {
  let value = 0n;
  for (const part of parts) value = (value << 8n) | BigInt(part);
  return value;
}

export function ipv4BigIntToParts(integer) {
  if (typeof integer !== 'bigint' || integer < 0n || integer > 0xffffffffn) {
    throw new IpCageError(CODE.INVALID_INPUT, 'IPv4 integer must be in the unsigned 32 bit range');
  }
  return [
    Number((integer >> 24n) & 255n),
    Number((integer >> 16n) & 255n),
    Number((integer >> 8n) & 255n),
    Number(integer & 255n)
  ];
}

export function ipv4IntegerToString(integer) {
  return ipv4BigIntToParts(integer).join('.');
}

function numericTokenKind(token) {
  if (/^0[xX][0-9A-Fa-f]+$/u.test(token)) return 'hexadecimal';
  if (/^0[0-7]+$/u.test(token) && token.length > 1) return 'octal';
  if (/^0[0-9]+$/u.test(token) && token.length > 1) return 'leading-zero-decimal';
  if (/^[0-9]+$/u.test(token)) return 'decimal';
  if (/^[+-][0-9]+$/u.test(token)) return 'signed-decimal';
  return null;
}

function strictIpv4Parts(text) {
  if (text.includes('%')) {
    throw new IpCageError(CODE.IPV4_ZONE_ID, 'IPv4 zone identifiers are not valid IP literals', { position: text.indexOf('%') });
  }
  if (text.endsWith('.')) {
    throw new IpCageError(CODE.IPV4_TRAILING_DOT, 'IPv4 literals must not end with a dot', { position: text.length - 1 });
  }
  const pieces = text.split('.');
  if (pieces.length !== 4) {
    if (pieces.length < 4 && pieces.every((piece) => numericTokenKind(piece) !== null)) {
      if (pieces.length === 1) {
        const kind = numericTokenKind(pieces[0]);
        const code = kind === 'hexadecimal' ? CODE.IPV4_HEX : kind === 'octal' ? CODE.IPV4_OCTAL : CODE.IPV4_DECIMAL_INTEGER;
        throw new IpCageError(code, 'single integer IPv4 forms are ambiguous and are rejected');
      }
      throw new IpCageError(CODE.IPV4_SHORTHAND, 'short dotted IPv4 forms are ambiguous and are rejected');
    }
    throw new IpCageError(CODE.INVALID_IPV4, 'IPv4 literals must contain exactly four decimal parts');
  }

  const parts = [];
  for (let index = 0; index < pieces.length; index += 1) {
    const piece = pieces[index];
    const kind = numericTokenKind(piece);
    if (kind === 'hexadecimal') {
      throw new IpCageError(CODE.IPV4_HEX, 'hexadecimal IPv4 parts are ambiguous and are rejected', { index });
    }
    if (kind === 'octal') {
      throw new IpCageError(CODE.IPV4_OCTAL, 'octal IPv4 parts are ambiguous and are rejected', { index });
    }
    if (kind === 'leading-zero-decimal') {
      throw new IpCageError(CODE.IPV4_LEADING_ZERO, 'IPv4 decimal parts must not have leading zeroes', { index });
    }
    if (kind !== 'decimal') {
      throw new IpCageError(CODE.INVALID_IPV4, 'IPv4 parts must be decimal digits only', { index });
    }
    if (piece.length > 3) {
      throw new IpCageError(CODE.IPV4_OVERFLOW, 'IPv4 decimal part exceeds 255', { index, value: piece });
    }
    const value = Number(piece);
    if (value > 255) {
      throw new IpCageError(CODE.IPV4_OVERFLOW, 'IPv4 decimal part exceeds 255', { index, value: piece });
    }
    parts.push(value);
  }
  return parts;
}

function legacyNumber(token) {
  const kind = numericTokenKind(token);
  if (kind === null) return null;
  let base = 10;
  let digits = token;
  let negative = false;
  if (kind === 'hexadecimal') {
    base = 16;
    digits = token.slice(2);
  } else if (kind === 'octal') {
    base = 8;
    digits = token.slice(1);
  } else if (kind === 'signed-decimal') {
    negative = token.startsWith('-');
    digits = token.slice(1);
  }
  let value = 0n;
  for (const character of digits) {
    const digit = Number.parseInt(character, base);
    if (!Number.isInteger(digit) || digit < 0 || digit >= base) return null;
    value = value * BigInt(base) + BigInt(digit);
  }
  if (negative) value = -value;
  return { value, kind };
}

function parseLegacyIpv4(text) {
  const pieces = text.split('.');
  if (pieces.length < 1 || pieces.length > 4) return null;
  if (pieces.some((piece) => piece.length === 0)) return null;
  const widths = pieces.length === 4
    ? [8, 8, 8, 8]
    : pieces.length === 3
      ? [8, 8, 16]
      : pieces.length === 2
        ? [8, 24]
        : [32];
  let integer = 0n;
  let overflow = false;
  const kinds = [];
  for (let index = 0; index < pieces.length; index += 1) {
    const parsed = legacyNumber(pieces[index]);
    if (parsed === null) return null;
    kinds.push(parsed.kind);
    const width = widths[index];
    const modulus = 1n << BigInt(width);
    const maximum = modulus - 1n;
    let value = parsed.value;
    if (value < 0n || value > maximum) overflow = true;
    value = ((value % modulus) + modulus) % modulus;
    integer = (integer << BigInt(width)) | value;
  }
  return { integer, canonical: ipv4IntegerToString(integer), overflow, kinds, partCount: pieces.length };
}

function finding(code, severity, message, details) {
  return deepFreeze({ code, severity, message, ...(details || {}) });
}

export function detectAmbiguousIpv4(input) {
  if (typeof input !== 'string') {
    throw new IpCageError(CODE.INVALID_INPUT, 'detectAmbiguousIpv4 input must be a string');
  }
  if (input.length > IPV4_DEFAULT_MAX_INPUT_LENGTH) {
    throw new IpCageError(CODE.INPUT_TOO_LONG, 'IPv4 diagnostic input exceeds the length limit', {
      limit: IPV4_DEFAULT_MAX_INPUT_LENGTH,
      actual: input.length
    });
  }

  const findings = [];
  const forms = [];
  let strictValid = false;
  try {
    strictIpv4Parts(input);
    strictValid = true;
  } catch {
    strictValid = false;
  }

  let working = input;
  const unsafe = firstUnsafeCharacter(working);
  if (unsafe) {
    forms.push(unsafe.code === 'control' ? 'control-character' : 'bidi-control');
    findings.push(finding(
      unsafe.code === 'control' ? CODE.CONTROL_CHARACTER : CODE.BIDI_CONTROL,
      IPCAGE_SEVERITY.HIGH,
      'input contains a hidden or control character',
      { position: unsafe.index }
    ));
  }
  if (hasUnpairedSurrogate(working)) {
    forms.push('unpaired-surrogate');
    findings.push(finding(CODE.UNPAIRED_SURROGATE, IPCAGE_SEVERITY.HIGH, 'input contains an unpaired surrogate'));
  }
  if (/\s/u.test(working)) {
    forms.push('whitespace');
    findings.push(finding(CODE.WHITESPACE, IPCAGE_SEVERITY.HIGH, 'input contains whitespace'));
    working = working.trim();
  }
  if (working.includes('%')) {
    forms.push('zone-id');
    findings.push(finding(CODE.IPV4_ZONE_ID, IPCAGE_SEVERITY.HIGH, 'input contains a zone identifier'));
    working = working.slice(0, working.indexOf('%'));
  }
  if (working.endsWith('.')) {
    forms.push('trailing-dot');
    findings.push(finding(CODE.IPV4_TRAILING_DOT, IPCAGE_SEVERITY.MEDIUM, 'input ends with a dot'));
    working = working.slice(0, -1);
  }

  const legacy = parseLegacyIpv4(working);
  if (legacy) {
    for (const kind of new Set(legacy.kinds)) {
      if (kind === 'hexadecimal') forms.push('hexadecimal');
      if (kind === 'octal') forms.push('octal');
      if (kind === 'leading-zero-decimal') forms.push('leading-zero');
      if (kind === 'signed-decimal') forms.push('signed-decimal');
    }
    if (legacy.partCount === 1) forms.push(legacy.kinds[0] === 'hexadecimal' ? 'hexadecimal-integer' : legacy.kinds[0] === 'octal' ? 'octal-integer' : 'decimal-integer');
    if (legacy.partCount === 2 || legacy.partCount === 3) forms.push('shorthand');
    if (legacy.overflow) {
      forms.push('overflow');
      findings.push(finding(CODE.IPV4_OVERFLOW, IPCAGE_SEVERITY.HIGH, 'a numeric part overflows its legacy field width'));
    }
    if (!strictValid) {
      const primary = forms.includes('hexadecimal') || forms.includes('hexadecimal-integer')
        ? CODE.IPV4_HEX
        : forms.includes('octal') || forms.includes('octal-integer')
          ? CODE.IPV4_OCTAL
          : forms.includes('decimal-integer')
            ? CODE.IPV4_DECIMAL_INTEGER
            : forms.includes('shorthand')
              ? CODE.IPV4_SHORTHAND
              : forms.includes('leading-zero')
                ? CODE.IPV4_LEADING_ZERO
                : CODE.INVALID_IPV4;
      findings.push(finding(primary, IPCAGE_SEVERITY.HIGH, 'input is not canonical dotted decimal IPv4 but can be interpreted by legacy parsers'));
    }
  } else if (!strictValid) {
    findings.push(finding(CODE.INVALID_IPV4, IPCAGE_SEVERITY.HIGH, 'input is not a recognized IPv4 literal'));
  }

  if (strictValid && forms.length === 0) forms.push('canonical-dotted-decimal');
  const uniqueForms = Array.from(new Set(forms));
  const valid = strictValid || legacy !== null;
  const canonical = strictValid ? input : legacy ? legacy.canonical : null;
  const ambiguous = valid && (!strictValid || uniqueForms.some((form) => form !== 'canonical-dotted-decimal'));

  return deepFreeze({
    input,
    valid,
    strictValid,
    ambiguous,
    canonical,
    normalizedIpv4: canonical,
    overflow: legacy ? legacy.overflow : false,
    forms: uniqueForms,
    findings
  });
}

export function parseIpv4(input, options) {
  const resolved = resolveIpv4Options(options, 'parseIpv4');
  assertBoundedString(input, resolved.maxInputLength, 'parseIpv4');
  assertNoWhitespace(input, 'parseIpv4');
  let parts;
  if (resolved.allowAmbiguousIpv4) {
    const diagnostic = detectAmbiguousIpv4(input);
    if (!diagnostic.valid || diagnostic.forms.includes('control-character') || diagnostic.forms.includes('bidi-control') || diagnostic.forms.includes('whitespace') || diagnostic.forms.includes('zone-id')) {
      throw new IpCageError(CODE.INVALID_IPV4, 'IPv4 input cannot be safely normalized');
    }
    parts = strictIpv4Parts(diagnostic.canonical);
  } else {
    parts = strictIpv4Parts(input);
  }
  const integer = ipv4PartsToBigInt(parts);
  const canonical = parts.join('.');
  return deepFreeze({
    input,
    valid: true,
    version: 4,
    canonical,
    integer,
    integerString: integer.toString(10),
    parts,
    bytes: parts,
    bracketed: false,
    zone: null,
    embeddedIpv4: null,
    tunnel: null
  });
}

export function isValidIpv4PartCount(value) {
  return Number.isSafeInteger(value) && value >= 0 && value <= IPV4_BITS;
}
