/* Family-dispatching strict IP parser. */

import { CODE, IpCageError } from './errors.mjs';
import { detectAmbiguousIpv4, parseIpv4 } from './ipv4.mjs';
import { parseIpv6 } from './ipv6.mjs';
import {
  assertBoundedString,
  assertNoWhitespace,
  booleanOption,
  integerOption,
  validateOptionsObject
} from './utils.mjs';

const PARSE_OPTION_KEYS = Object.freeze(['maxInputLength', 'allowZoneIds', 'allowAmbiguousIpv4']);

export function resolveParseOptions(options, caller = 'parseIp') {
  const source = validateOptionsObject(options, PARSE_OPTION_KEYS, caller);
  return Object.freeze({
    maxInputLength: integerOption(source, 'maxInputLength', 255, 1, 4096, caller),
    allowZoneIds: booleanOption(source, 'allowZoneIds', false, caller),
    allowAmbiguousIpv4: booleanOption(source, 'allowAmbiguousIpv4', false, caller)
  });
}

export function parseIp(input, options) {
  const resolved = resolveParseOptions(options, 'parseIp');
  assertBoundedString(input, resolved.maxInputLength, 'parseIp');
  assertNoWhitespace(input, 'parseIp');
  if (input.includes(':') || input.startsWith('[')) {
    return parseIpv6(input, {
      maxInputLength: resolved.maxInputLength,
      allowZoneIds: resolved.allowZoneIds
    });
  }
  return parseIpv4(input, {
    maxInputLength: resolved.maxInputLength,
    allowAmbiguousIpv4: resolved.allowAmbiguousIpv4
  });
}

export function canonicalizeIp(input, options) {
  return parseIp(input, options).canonical;
}

export function ipVersion(input, options) {
  return parseIp(input, options).version;
}

export function isIp(input, options) {
  try {
    parseIp(input, options);
    return true;
  } catch (error) {
    if (error instanceof IpCageError) return false;
    throw error;
  }
}

export function assertIp(input, options) {
  const parsed = parseIp(input, options);
  if (!parsed.valid) throw new IpCageError(CODE.INVALID_INPUT, 'input is not a valid IP address');
  return parsed;
}

export { detectAmbiguousIpv4, parseIpv4, parseIpv6 };
