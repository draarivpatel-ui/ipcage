/* Shared deterministic validation helpers. No network or platform state is read here. */

import { CODE, IpCageError } from './errors.mjs';

export const CONTROL_CHARACTER_PATTERN = /[\u0000-\u001F\u007F-\u009F]/u;
export const BIDI_OR_INVISIBLE_PATTERN = /[\u00AD\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/u;
export const WHITESPACE_PATTERN = /\s/u;

export function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

export function validateOptionsObject(options, allowedKeys, caller) {
  if (options === undefined) return {};
  if (!isPlainObject(options)) {
    throw new IpCageError(CODE.INVALID_OPTIONS, caller + ' options must be a plain object');
  }
  for (const key of Object.keys(options)) {
    if (!allowedKeys.includes(key)) {
      throw new IpCageError(CODE.INVALID_OPTIONS, caller + ' unknown option ' + key, { value: key });
    }
  }
  return options;
}

export function booleanOption(options, key, defaultValue, caller) {
  const value = Object.prototype.hasOwnProperty.call(options, key) ? options[key] : defaultValue;
  if (typeof value !== 'boolean') {
    throw new IpCageError(CODE.INVALID_OPTIONS, caller + ' option ' + key + ' must be a boolean', { value: String(value) });
  }
  return value;
}

export function integerOption(options, key, defaultValue, minimum, maximum, caller) {
  const value = Object.prototype.hasOwnProperty.call(options, key) ? options[key] : defaultValue;
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new IpCageError(CODE.INVALID_OPTIONS, caller + ' option ' + key + ' must be an integer in range', {
      value: String(value),
      limit: maximum
    });
  }
  return value;
}

export function hasUnpairedSurrogate(text) {
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code >= 0xD800 && code <= 0xDBFF) {
      const next = text.charCodeAt(index + 1);
      if (!(next >= 0xDC00 && next <= 0xDFFF)) return true;
      index += 1;
    } else if (code >= 0xDC00 && code <= 0xDFFF) {
      return true;
    }
  }
  return false;
}

export function firstUnsafeCharacter(text) {
  for (let index = 0; index < text.length; index += 1) {
    const code = text.codePointAt(index);
    if (code <= 0x1F || (code >= 0x7F && code <= 0x9F)) {
      return { code: 'control', index };
    }
    if (
      code === 0x00AD ||
      (code >= 0x200B && code <= 0x200F) ||
      (code >= 0x202A && code <= 0x202E) ||
      (code >= 0x2066 && code <= 0x2069) ||
      code === 0xFEFF
    ) {
      return { code: 'bidi', index };
    }
    if (code > 0xFFFF) index += 1;
  }
  return null;
}

export function assertBoundedString(input, maxInputLength, caller) {
  if (typeof input !== 'string') {
    throw new IpCageError(CODE.INVALID_INPUT, caller + ' input must be a string');
  }
  if (input.length === 0) {
    throw new IpCageError(CODE.INVALID_INPUT, caller + ' input must not be empty');
  }
  if (input.length > maxInputLength) {
    throw new IpCageError(CODE.INPUT_TOO_LONG, caller + ' input exceeds the configured length limit', {
      limit: maxInputLength,
      actual: input.length
    });
  }
  if (hasUnpairedSurrogate(input)) {
    throw new IpCageError(CODE.UNPAIRED_SURROGATE, caller + ' input contains an unpaired surrogate');
  }
  const unsafe = firstUnsafeCharacter(input);
  if (unsafe) {
    throw new IpCageError(
      unsafe.code === 'control' ? CODE.CONTROL_CHARACTER : CODE.BIDI_CONTROL,
      caller + ' input contains a hidden or control character',
      { position: unsafe.index }
    );
  }
  return input;
}

export function assertNoWhitespace(input, caller) {
  const match = WHITESPACE_PATTERN.exec(input);
  if (match) {
    throw new IpCageError(CODE.WHITESPACE, caller + ' input contains whitespace', { position: match.index });
  }
  return input;
}

export function deepFreeze(value, seen = new Set()) {
  if (value === null || typeof value !== 'object' || seen.has(value)) return value;
  seen.add(value);
  for (const key of Object.keys(value)) deepFreeze(value[key], seen);
  return Object.freeze(value);
}

export function uniqueStrings(values) {
  return Array.from(new Set(values));
}

export function compareBigInt(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

export function maskForBits(bits, prefixLength) {
  if (prefixLength === 0) return 0n;
  return ((1n << BigInt(prefixLength)) - 1n) << BigInt(bits - prefixLength);
}

export function networkOf(integer, bits, prefixLength) {
  return integer & maskForBits(bits, prefixLength);
}

export function extractBits(integer, start, length, totalBits = 128) {
  const shift = BigInt(totalBits - start - length);
  const mask = (1n << BigInt(length)) - 1n;
  return (integer >> shift) & mask;
}
