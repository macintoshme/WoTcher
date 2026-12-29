import { describe, expect, it } from 'vitest';
import { strictParse } from '../src/strict-json.js';
import { StrictJsonError } from '../src/errors.js';

const bad = (text: string, maxBytes?: number) => expect(() => strictParse(text, maxBytes)).toThrow(StrictJsonError);

describe('strict JSON parser (05 rule 4 defense)', () => {
  it('parses canonical documents', () => {
    expect(strictParse('{"a":1,"b":[true,null],"c":"x"}')).toEqual({ a: 1, b: [true, null], c: 'x' });
    expect(strictParse(' 123 ')).toBe(123);
    expect(strictParse('"\\u00e9\\ud83d\\ude00"')).toBe('é😀');
    expect(strictParse('{"":""}')).toEqual({ '': '' });
  });

  it('rejects duplicate keys at every level', () => {
    bad('{"a":1,"a":2}');
    bad('{"a":{"b":1,"b":2}}');
    bad('{"sig":"x","sig":"y"}');
  });

  it('rejects trailing data and invalid literals', () => {
    bad('1 2');
    bad('{"a":1}x');
    bad('tru');
    bad('{"a":undefined}');
    bad('NaN');
    bad('Infinity');
    bad('-Infinity');
    bad('{"a":1,}');
    bad('[,]');
    bad('{}{}');
  });

  it('rejects non-canonical numbers', () => {
    bad('+1');
    bad('.5');
    bad('1.');
    bad('01');
    bad('1e999'); // non-finite
    bad('{"n":12345678901234567890123}'); // beyond 2^53
    bad('{"n":-9007199254740993}');
  });

  it('rejects raw control characters and lone surrogates', () => {
    bad(`{"a":"b${String.fromCharCode(1)}c"}`);
    bad('"\\ud800"');
    bad('"\\udfff"');
    bad('"\\ud800\\u0041"');
  });

  it('enforces depth and size caps', () => {
    bad('['.repeat(70) + ']'.repeat(70));
    expect(() => strictParse(JSON.stringify({ x: 'y'.repeat(200) }), 64)).toThrow(StrictJsonError);
  });
});
