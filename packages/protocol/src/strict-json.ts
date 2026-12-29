import { StrictJsonError } from './errors.js';

/**
 * Strict JSON parser for wire input (05 rule 4: forgery-via-parser-confusion
 * defense). Stricter than JSON.parse:
 *  - rejects duplicate object keys (JSON.parse silently keeps the last)
 *  - rejects trailing data, leading '+', leading zeros, '.5', '1.'
 *  - rejects NaN/Infinity/undefined literals and raw control characters
 *  - rejects integers beyond 2^53 (canonical-JSON safe range)
 *  - depth cap
 * Only this parser may touch untrusted artifact text; canonical output is
 * produced separately via RFC 8785 canonicalization of the parsed value.
 */
const MAX_DEPTH = 64;

export function strictParse(text: string, maxBytes = 1_048_576): unknown {
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    throw new StrictJsonError(`input exceeds ${maxBytes} bytes`, 0);
  }
  let i = 0;

  const fail = (msg: string): never => {
    throw new StrictJsonError(msg, i);
  };
  const ws = () => {
    while (i < text.length && (text[i] === ' ' || text[i] === '\t' || text[i] === '\n' || text[i] === '\r')) i++;
  };
  const keyword = (lit: string, val: unknown) => {
    if (text.startsWith(lit, i)) {
      i += lit.length;
      return val;
    }
    fail('invalid literal');
  };

  const parseValue = (depth: number): unknown => {
    if (depth > MAX_DEPTH) fail('nesting too deep');
    ws();
    if (i >= text.length) fail('unexpected end of input');
    const c = text[i];
    if (c === '{') return parseObject(depth);
    if (c === '[') return parseArray(depth);
    if (c === '"') return parseString();
    if (c === 't') return keyword('true', true);
    if (c === 'f') return keyword('false', false);
    if (c === 'n') return keyword('null', null);
    return parseNumber();
  };

  const parseObject = (depth: number): Record<string, unknown> => {
    i++; // {
    const obj: Record<string, unknown> = {};
    ws();
    if (text[i] === '}') {
      i++;
      return obj;
    }
    for (;;) {
      ws();
      if (text[i] !== '"') fail('expected string key');
      const key = parseString();
      ws();
      if (text[i] !== ':') fail('expected ":"');
      i++;
      const val = parseValue(depth + 1);
      if (Object.prototype.hasOwnProperty.call(obj, key)) {
        fail(`duplicate key ${JSON.stringify(key)}`);
      }
      obj[key] = val;
      ws();
      if (text[i] === ',') {
        i++;
        continue;
      }
      if (text[i] === '}') {
        i++;
        return obj;
      }
      fail('expected "," or "}"');
    }
  };

  const parseArray = (depth: number): unknown[] => {
    i++; // [
    const arr: unknown[] = [];
    ws();
    if (text[i] === ']') {
      i++;
      return arr;
    }
    for (;;) {
      arr.push(parseValue(depth + 1));
      ws();
      if (text[i] === ',') {
        i++;
        continue;
      }
      if (text[i] === ']') {
        i++;
        return arr;
      }
      fail('expected "," or "]"');
    }
  };

  const parseString = (): string => {
    if (text[i] !== '"') fail('expected \'"\'');
    i++;
    let out = '';
    for (;;) {
      if (i >= text.length) fail('unterminated string');
      const c = text[i];
      if (c === '"') {
        i++;
        return out;
      }
      if (c === '\\') {
        out += parseEscape();
        continue;
      }
      if (c.charCodeAt(0) < 0x20) fail('raw control character in string');
      out += c;
      i++;
    }
  };

  const parseEscape = (): string => {
    // consumes the backslash sequence starting at text[i] === '\\'
    i++; // backslash
    const e = text[i];
    i++;
    switch (e) {
      case '"':
        return '"';
      case '\\':
        return '\\';
      case '/':
        return '/';
      case 'b':
        return '\b';
      case 'f':
        return '\f';
      case 'n':
        return '\n';
      case 'r':
        return '\r';
      case 't':
        return '\t';
      case 'u': {
        const hex = text.slice(i, i + 4);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail('bad \\u escape');
        i += 4;
        const cp = parseInt(hex, 16);
        if (cp >= 0xd800 && cp <= 0xdbff) {
          // surrogate pair required for non-character values
          if (text.startsWith('\\u', i)) {
            const hex2 = text.slice(i + 2, i + 6);
            if (/^[0-9a-fA-F]{4}$/.test(hex2)) {
              const lo = parseInt(hex2, 16);
              if (lo >= 0xdc00 && lo <= 0xdfff) {
                i += 6;
                const full = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                return String.fromCodePoint(full);
              }
            }
          }
          fail('lone surrogate escape');
        }
        if (cp >= 0xdc00 && cp <= 0xdfff) fail('lone surrogate escape');
        return String.fromCharCode(cp);
      }
      default:
        return fail('invalid escape');
    }
  };

  const parseNumber = (): number => {
    const m = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(text.slice(i, i + 40));
    if (!m) return fail('invalid number');
    i += m[0].length;
    const n = Number(m[0]);
    if (!Number.isFinite(n)) return fail('non-finite number');
    const isIntLiteral = !/[.eE]/.test(m[0]);
    if (isIntLiteral && Math.abs(n) > Number.MAX_SAFE_INTEGER) return fail('integer exceeds safe range');
    return n;
  };

  const value = parseValue(0);
  ws();
  if (i !== text.length) fail('trailing data');
  return value;
}
