/* Trusted-proxy aware X-Forwarded-For and RFC 7239 Forwarded client extraction. */

import { CODE, IpCageError, IPCAGE_SEVERITY } from './errors.mjs';
import { createCidrSet } from './cidr.mjs';
import { parseIp } from './ip.mjs';
import {
  booleanOption,
  deepFreeze,
  firstUnsafeCharacter,
  integerOption,
  isPlainObject,
  validateOptionsObject
} from './utils.mjs';

const HEADER_OPTION_KEYS = Object.freeze([
  'trustedProxies',
  'remoteAddress',
  'preferForwarded',
  'maxHeaderLength',
  'maxEntries',
  'rejectHostBits'
]);
const HEADER_NAME_PATTERN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/u;

function resolveHeaderOptions(options) {
  const source = validateOptionsObject(options, HEADER_OPTION_KEYS, 'extractClientIp');
  if (typeof source.remoteAddress !== 'string' || source.remoteAddress.length === 0) {
    throw new IpCageError(CODE.INVALID_OPTIONS, 'extractClientIp requires the immediate peer remoteAddress string');
  }
  return Object.freeze({
    trustedProxies: source.trustedProxies === undefined ? [] : source.trustedProxies,
    remoteAddress: source.remoteAddress,
    preferForwarded: booleanOption(source, 'preferForwarded', true, 'extractClientIp'),
    maxHeaderLength: integerOption(source, 'maxHeaderLength', 16384, 1, 1048576, 'extractClientIp'),
    maxEntries: integerOption(source, 'maxEntries', 64, 1, 1024, 'extractClientIp'),
    rejectHostBits: booleanOption(source, 'rejectHostBits', true, 'extractClientIp')
  });
}

function headerValueCheck(name, value, maxHeaderLength) {
  if (typeof value !== 'string') {
    throw new IpCageError(CODE.HEADER_INVALID, 'header ' + name + ' value must be a string', { header: name });
  }
  if (value.length > maxHeaderLength) {
    throw new IpCageError(CODE.HEADER_TOO_LONG, 'header ' + name + ' exceeds the configured length limit', {
      header: name,
      limit: maxHeaderLength,
      actual: value.length
    });
  }
  const unsafe = firstUnsafeCharacter(value);
  if (unsafe) {
    throw new IpCageError(CODE.HEADER_INVALID, 'header ' + name + ' contains a hidden or control character', {
      header: name,
      position: unsafe.index
    });
  }
}

export function normalizeHeaderInput(headers, maxHeaderLength = 16384) {
  const output = new Map();
  const add = (name, value) => {
    if (typeof name !== 'string' || !HEADER_NAME_PATTERN.test(name)) {
      throw new IpCageError(CODE.HEADER_INVALID, 'header name is invalid', { header: String(name) });
    }
    const lower = name.toLowerCase();
    const values = Array.isArray(value) ? value : [value];
    for (const item of values) {
      if (item === undefined) continue;
      headerValueCheck(lower, item, maxHeaderLength);
      if (output.has(lower)) {
        const combinedLength = output.get(lower).length + 1 + item.length;
        if (combinedLength > maxHeaderLength) {
          throw new IpCageError(CODE.HEADER_TOO_LONG, 'header ' + lower + ' exceeds the configured length limit', {
            header: lower,
            limit: maxHeaderLength,
            actual: combinedLength
          });
        }
        output.set(lower, output.get(lower) + ',' + item);
      } else {
        output.set(lower, item);
      }
    }
  };

  if (headers instanceof Map) {
    for (const [name, value] of headers.entries()) add(name, value);
  } else if (Array.isArray(headers)) {
    for (const pair of headers) {
      if (!Array.isArray(pair) || pair.length !== 2) {
        throw new IpCageError(CODE.HEADER_INVALID, 'header pair input must contain [name, value] entries');
      }
      add(pair[0], pair[1]);
    }
  } else if (isPlainObject(headers)) {
    for (const name of Object.keys(headers)) add(name, headers[name]);
  } else {
    throw new IpCageError(CODE.INVALID_INPUT, 'headers must be a plain object, Map, or array of pairs');
  }
  for (const [name, value] of output.entries()) headerValueCheck(name, value, maxHeaderLength);
  return output;
}

function splitOutsideQuotes(value, delimiter) {
  const parts = [];
  let current = '';
  let quoted = false;
  let escaped = false;
  for (const character of value) {
    if (escaped) {
      current += character;
      escaped = false;
      continue;
    }
    if (quoted && character === '\\') {
      current += character;
      escaped = true;
      continue;
    }
    if (character === '"') {
      quoted = !quoted;
      current += character;
      continue;
    }
    if (!quoted && character === delimiter) {
      parts.push(current);
      current = '';
    } else {
      current += character;
    }
  }
  parts.push(current);
  return parts;
}

function unquoteHttpValue(text) {
  if (!text.startsWith('"')) return text;
  if (text.length < 2 || !text.endsWith('"')) return null;
  let output = '';
  let escaped = false;
  for (let index = 1; index < text.length - 1; index += 1) {
    const character = text[index];
    if (escaped) {
      if (!/^[\t !-~]$/u.test(character)) return null;
      output += character;
      escaped = false;
    } else if (character === '\\') {
      escaped = true;
    } else {
      output += character;
    }
  }
  return escaped ? null : output;
}

function validPort(text) {
  if (!/^[0-9]{1,5}$/u.test(text)) return false;
  const value = Number(text);
  return value >= 0 && value <= 65535;
}

function trimHttpOws(text) {
  let start = 0;
  let end = text.length;
  while (start < end && (text[start] === ' ' || text[start] === '\t')) start += 1;
  while (end > start && (text[end - 1] === ' ' || text[end - 1] === '\t')) end -= 1;
  return text.slice(start, end);
}

function quotesAreBalanced(text) {
  let quoted = false;
  let escaped = false;
  for (const character of text) {
    if (escaped) {
      escaped = false;
      continue;
    }
    if (quoted && character === '\\') {
      escaped = true;
      continue;
    }
    if (character === '"') quoted = !quoted;
  }
  return !quoted && !escaped;
}

function parseForwardedAddress(value) {
  let text = trimHttpOws(value);
  if (text.length === 0) return { valid: false, canonical: null, nonIp: true };
  const lower = text.toLowerCase();
  if (lower === 'unknown' || lower === 'hidden' || text.startsWith('_')) {
    return { valid: false, canonical: null, nonIp: true };
  }
  if (text.startsWith('"')) {
    text = unquoteHttpValue(text);
    if (text === null) return { valid: false, canonical: null, nonIp: false };
  }

  let candidate = text;
  if (candidate.startsWith('[')) {
    const close = candidate.indexOf(']');
    if (close === -1) return { valid: false, canonical: null, nonIp: false };
    const rest = candidate.slice(close + 1);
    if (rest.length > 0) {
      if (!rest.startsWith(':') || !validPort(rest.slice(1))) return { valid: false, canonical: null, nonIp: false };
    }
    candidate = candidate.slice(1, close);
  } else {
    const colonCount = candidate.split(':').length - 1;
    if (colonCount === 1) {
      const split = candidate.lastIndexOf(':');
      const port = candidate.slice(split + 1);
      const address = candidate.slice(0, split);
      if (validPort(port) && !address.includes(':')) candidate = address;
    }
  }
  try {
    return { valid: true, canonical: parseIp(candidate).canonical, nonIp: false };
  } catch {
    return { valid: false, canonical: null, nonIp: false };
  }
}

function parseXffChain(value, maxEntries) {
  const pieces = value.split(',');
  if (pieces.length > maxEntries) {
    throw new IpCageError(CODE.HEADER_ENTRIES_EXCEEDED, 'X-Forwarded-For contains too many entries', {
      limit: maxEntries,
      actual: pieces.length,
      header: 'x-forwarded-for'
    });
  }
  return pieces.map((piece, index) => ({ index, ...parseForwardedAddress(piece) }));
}

function parseForwardedChain(value, maxEntries) {
  const elements = splitOutsideQuotes(value, ',');
  if (elements.length > maxEntries) {
    throw new IpCageError(CODE.HEADER_ENTRIES_EXCEEDED, 'Forwarded contains too many entries', {
      limit: maxEntries,
      actual: elements.length,
      header: 'forwarded'
    });
  }
  return elements.map((element, index) => {
    if (!quotesAreBalanced(element)) return { index, valid: false, canonical: null, nonIp: false };
    let forValue = null;
    let forCount = 0;
    let malformed = false;
    for (const parameter of splitOutsideQuotes(element, ';')) {
      if (trimHttpOws(parameter).length === 0) continue;
      const equal = parameter.indexOf('=');
      if (equal <= 0) {
        malformed = true;
        continue;
      }
      const name = trimHttpOws(parameter.slice(0, equal)).toLowerCase();
      if (name.length === 0) malformed = true;
      if (name === 'for') {
        forCount += 1;
        if (forValue === null) forValue = trimHttpOws(parameter.slice(equal + 1));
      }
    }
    if (malformed || forCount !== 1 || forValue === null) return { index, valid: false, canonical: null, nonIp: false };
    return { index, ...parseForwardedAddress(forValue) };
  });
}

function makeFinding(code, severity, message, extra) {
  return deepFreeze({ code, severity, message, ...(extra || {}) });
}

function finishExtraction(remoteAddress, source, trusted, entries, selected, findings) {
  return deepFreeze({
    ip: selected ? selected.canonical : null,
    canonical: selected ? selected.canonical : null,
    source,
    trusted,
    remoteAddress,
    chain: entries.map((entry) => entry.canonical),
    untrustedIndex: selected ? selected.index : null,
    findings
  });
}

function selectClient(entries, trustSet) {
  if (entries.length === 0) return { selected: null, invalid: null, allTrusted: false };
  for (let index = entries.length - 1; index >= 0; index -= 1) {
    const entry = entries[index];
    if (!entry.valid) return { selected: entry, invalid: entry, allTrusted: false };
    if (!trustSet.contains(entry.canonical)) return { selected: entry, invalid: null, allTrusted: false };
  }
  return { selected: entries[0], invalid: null, allTrusted: true };
}

export function extractClientIp(headers, options) {
  const resolved = resolveHeaderOptions(options);
  const normalized = normalizeHeaderInput(headers, resolved.maxHeaderLength);
  let remote;
  try {
    remote = parseIp(resolved.remoteAddress);
  } catch (error) {
    throw new IpCageError(CODE.TRUSTED_PROXY_INVALID, 'remoteAddress is not a valid strict IP literal', {
      ip: resolved.remoteAddress
    });
  }
  let trustSet;
  if (resolved.trustedProxies && typeof resolved.trustedProxies === 'object' && resolved.trustedProxies.isIpCageCidrSet === true) {
    trustSet = resolved.trustedProxies;
  } else if (Array.isArray(resolved.trustedProxies)) {
    trustSet = createCidrSet(resolved.trustedProxies, { rejectHostBits: resolved.rejectHostBits });
  } else {
    throw new IpCageError(CODE.INVALID_OPTIONS, 'trustedProxies must be an array of CIDRs or an ipcage CIDR set');
  }

  const remoteTrusted = trustSet.contains(remote.canonical);
  if (!remoteTrusted) {
    return finishExtraction(remote.canonical, 'remote', false, [], {
      canonical: remote.canonical,
      index: null
    }, [makeFinding(CODE.CLIENT_IP_UNTRUSTED, IPCAGE_SEVERITY.INFO, 'immediate peer is not trusted, so forwarding headers are ignored')]);
  }

  const forwardedValue = normalized.get('forwarded');
  const xffValue = normalized.get('x-forwarded-for');
  const preferForwarded = resolved.preferForwarded;
  let source = null;
  let entries = [];
  if (preferForwarded && forwardedValue !== undefined) {
    source = 'forwarded';
    entries = parseForwardedChain(forwardedValue, resolved.maxEntries);
  } else if (!preferForwarded && xffValue !== undefined) {
    source = 'x-forwarded-for';
    entries = parseXffChain(xffValue, resolved.maxEntries);
  } else if (xffValue !== undefined) {
    source = 'x-forwarded-for';
    entries = parseXffChain(xffValue, resolved.maxEntries);
  } else if (forwardedValue !== undefined) {
    source = 'forwarded';
    entries = parseForwardedChain(forwardedValue, resolved.maxEntries);
  }

  if (!source || entries.length === 0) {
    return finishExtraction(remote.canonical, 'remote', true, [], {
      canonical: remote.canonical,
      index: null
    }, []);
  }

  const selection = selectClient(entries, trustSet);
  if (selection.invalid) {
    return finishExtraction(remote.canonical, source, true, entries, null, [
      makeFinding(CODE.CLIENT_IP_INVALID, IPCAGE_SEVERITY.HIGH, 'first untrusted forwarding entry is not a valid IP address', {
        index: selection.invalid.index,
        header: source
      })
    ]);
  }
  const findings = [];
  if (selection.allTrusted) {
    findings.push(makeFinding(CODE.CLIENT_IP_UNTRUSTED, IPCAGE_SEVERITY.LOW, 'every forwarding entry is trusted, so the leftmost entry is selected'));
  }
  return finishExtraction(remote.canonical, source, true, entries, selection.selected, findings);
}
