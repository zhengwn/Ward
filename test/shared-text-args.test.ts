import { describe, expect, it } from 'vitest';
import { WardError } from '../src/core/errors.js';
import { readIntegerArg, readRulesSelectionArg } from '../src/adapters/shared/args.js';
import {
  boundSnippet,
  boundText,
  lineColumnAt,
  lineTextAt,
  snippetAround,
} from '../src/adapters/shared/text.js';

describe('lineColumnAt', () => {
  it('returns 1-based positions and clamps the index', () => {
    expect(lineColumnAt('', 0)).toEqual({ line: 1, column: 1 });
    expect(lineColumnAt('', 5)).toEqual({ line: 1, column: 1 });
    expect(lineColumnAt('abc', 0)).toEqual({ line: 1, column: 1 });
    expect(lineColumnAt('abc', 3)).toEqual({ line: 1, column: 4 });
    expect(lineColumnAt('abc', 99)).toEqual({ line: 1, column: 4 });
    expect(lineColumnAt('abc', -5)).toEqual({ line: 1, column: 1 });
  });

  it('tracks newlines and CRLF line endings', () => {
    const text = 'ab\ncd\nef';
    expect(lineColumnAt(text, 3)).toEqual({ line: 2, column: 1 });
    expect(lineColumnAt(text, 4)).toEqual({ line: 2, column: 2 });
    expect(lineColumnAt(text, 6)).toEqual({ line: 3, column: 1 });
    expect(lineColumnAt('ab\r\ncd', 4)).toEqual({ line: 2, column: 1 });
  });
});

describe('lineTextAt', () => {
  it('returns 1-based lines without trailing newlines', () => {
    const text = 'one\ntwo\nthree';
    expect(lineTextAt(text, 1)).toBe('one');
    expect(lineTextAt(text, 2)).toBe('two');
    expect(lineTextAt(text, 3)).toBe('three');
    expect(lineTextAt(text, 4)).toBe('');
    expect(lineTextAt(text, 0)).toBe('');
    expect(lineTextAt(text, -1)).toBe('');
  });

  it('strips CR in CRLF lines', () => {
    const text = 'a\r\nb\r\n';
    expect(lineTextAt(text, 1)).toBe('a');
    expect(lineTextAt(text, 2)).toBe('b');
  });
});

describe('snippetAround', () => {
  it('returns the trimmed single line around the index', () => {
    const text = 'first line\n   const secret = "value";   \nthird line';
    expect(snippetAround(text, text.indexOf('secret'))).toBe('const secret = "value";');
  });

  it('truncates long lines with an ellipsis', () => {
    const text = 'abcdefghij';
    const snippet = snippetAround(text, 2, 6);
    expect(snippet).toBe('abc...');
    expect(snippet.length).toBe(6);
  });

  it('clamps out-of-range indexes', () => {
    const text = 'a\nb';
    expect(snippetAround(text, -10)).toBe('a');
    expect(snippetAround(text, 999)).toBe('b');
  });
});

describe('boundText and boundSnippet', () => {
  it('leaves short text unchanged', () => {
    expect(boundText('abc', 5)).toBe('abc');
    expect(boundText('abcde', 5)).toBe('abcde');
  });

  it('truncates with an ellipsis', () => {
    expect(boundText('abcdef', 5)).toBe('ab...');
    expect(boundText('abcdef', 3)).toBe('abc');
    expect(boundText('abcdef', 2)).toBe('ab');
    expect(boundText('abcdef', 0)).toBe('');
  });

  it('trims before bounding a snippet', () => {
    expect(boundSnippet('  hello  ')).toBe('hello');
    expect(boundSnippet('  ' + 'x'.repeat(250) + '  ')).toHaveLength(200);
    expect(boundSnippet('  ' + 'x'.repeat(250) + '  ').endsWith('...')).toBe(true);
  });
});

describe('readRulesSelectionArg', () => {
  it('reads a string or an array of strings', () => {
    expect(readRulesSelectionArg({})).toBeUndefined();
    expect(readRulesSelectionArg({ rules: 'none' })).toBe('none');
    expect(readRulesSelectionArg({ rules: 'frontend' })).toBe('frontend');
    expect(readRulesSelectionArg({ rules: ['frontend', 'frontend.secret.token'] })).toEqual([
      'frontend',
      'frontend.secret.token',
    ]);
    expect(readRulesSelectionArg({ rules: [] })).toEqual([]);
  });

  it('throws INVALID_ARGUMENT with an actionable hint for invalid values', () => {
    for (const value of [42, null, true, ['frontend', 7], { pack: 'frontend' }]) {
      let caught: unknown;
      try {
        readRulesSelectionArg({ rules: value });
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(WardError);
      const wardError = caught as WardError;
      expect(wardError.code).toBe('INVALID_ARGUMENT');
      expect(wardError.message).toContain('"rules"');
      expect(wardError.hint).toContain('default');
      expect(wardError.hint).toContain('none');
      expect(wardError.hint).toContain('array');
      expect(wardError.hint).toContain('details.availableRules');
      expect(wardError.details).toEqual({ field: 'rules' });
    }
  });
});

describe('readIntegerArg', () => {
  it('returns present integer arguments and falls back otherwise', () => {
    expect(readIntegerArg({ maxFiles: 25 }, 'maxFiles', 1000)).toBe(25);
    expect(readIntegerArg({}, 'maxFiles', 1000)).toBe(1000);
    expect(readIntegerArg({ maxFiles: 1.5 }, 'maxFiles', 1000)).toBe(1000);
    expect(readIntegerArg({ maxFiles: '25' }, 'maxFiles', 1000)).toBe(1000);
    expect(readIntegerArg({ maxFiles: Number.NaN }, 'maxFiles', 1000)).toBe(1000);
    expect(readIntegerArg({ maxFiles: Number.POSITIVE_INFINITY }, 'maxFiles', 1000)).toBe(1000);
    expect(readIntegerArg({ maxFiles: null }, 'maxFiles', 1000)).toBe(1000);
  });
});
