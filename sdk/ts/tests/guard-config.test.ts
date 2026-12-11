// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Sphyr Agent Guard Contributors
//
// sdk/ts/tests/guard-config.test.ts
//
// Unit tests for guard-config.ts — GUARD-02, GUARD-03 coverage.
// Tests are kept free of McpServer, process, and child_process imports.

import { describe, it, expect } from 'vitest';
import { parseAllowedTools, parseDownstreamConfig } from '../guard-config.js';

describe('parseDownstreamConfig — valid inputs', () => {
  it('parses a single entry with name, command, args (no env)', () => {
    const result = parseDownstreamConfig('[{"name":"a","command":"npx","args":[]}]');
    expect(result).toHaveLength(1);
    expect(result[0]).toEqual({ name: 'a', command: 'npx', args: [] });
  });

  it('parses a single entry with all four fields including env', () => {
    const result = parseDownstreamConfig(
      '[{"name":"a","command":"npx","args":["--yes","server"],"env":{"K":"V","X":"Y"}}]',
    );
    expect(result).toHaveLength(1);
    expect(result[0].env).toEqual({ K: 'V', X: 'Y' });
  });

  it('returns empty array for empty array input', () => {
    const result = parseDownstreamConfig('[]');
    expect(result).toEqual([]);
  });

  it('parses multiple entries', () => {
    const result = parseDownstreamConfig(
      '[{"name":"a","command":"npx","args":[]},{"name":"b","command":"node","args":["server.js"]}]',
    );
    expect(result).toHaveLength(2);
    expect(result[0].name).toBe('a');
    expect(result[1].name).toBe('b');
  });
});

describe('parseDownstreamConfig — invalid JSON', () => {
  it('throws with exact message for non-JSON input', () => {
    expect(() => parseDownstreamConfig('not json')).toThrow(
      'SPHYR_DOWNSTREAM is not valid JSON',
    );
  });

  it('throws with exact message for empty string', () => {
    expect(() => parseDownstreamConfig('')).toThrow(
      'SPHYR_DOWNSTREAM is not valid JSON',
    );
  });
});

describe('parseDownstreamConfig — non-array root', () => {
  it('throws array message for object root', () => {
    expect(() => parseDownstreamConfig('{}')).toThrow(
      'SPHYR_DOWNSTREAM must be a JSON array of downstream server configs',
    );
  });

  it('throws array message for string root', () => {
    expect(() => parseDownstreamConfig('"hello"')).toThrow(
      'SPHYR_DOWNSTREAM must be a JSON array of downstream server configs',
    );
  });

  it('throws array message for null root', () => {
    expect(() => parseDownstreamConfig('null')).toThrow(
      'SPHYR_DOWNSTREAM must be a JSON array of downstream server configs',
    );
  });

  it('throws array message for number root', () => {
    expect(() => parseDownstreamConfig('42')).toThrow(
      'SPHYR_DOWNSTREAM must be a JSON array of downstream server configs',
    );
  });
});

describe('parseDownstreamConfig — missing fields', () => {
  it('throws with index-specific message for missing command field', () => {
    expect(() =>
      parseDownstreamConfig('[{"name":"my-server","args":[]}]'),
    ).toThrow('SPHYR_DOWNSTREAM[0].command is missing (server name: "my-server")');
  });

  it('throws with index-specific message for missing name field', () => {
    expect(() =>
      parseDownstreamConfig('[{"command":"npx","args":[]}]'),
    ).toThrow('SPHYR_DOWNSTREAM[0].name is missing (server name: "(unknown)")');
  });

  it('throws with index-specific message for missing args field', () => {
    expect(() =>
      parseDownstreamConfig('[{"name":"s","command":"npx"}]'),
    ).toThrow('SPHYR_DOWNSTREAM[0].args is missing (server name: "s")');
  });
});

describe('parseDownstreamConfig — wrong-type fields', () => {
  it('throws expected/got message for command: number', () => {
    expect(() =>
      parseDownstreamConfig('[{"name":"s","command":123,"args":[]}]'),
    ).toThrow(/SPHYR_DOWNSTREAM\[0\]\.command expected string, got number \(server name: "s"\)/);
  });

  it('throws message containing field path for args: string', () => {
    expect(() =>
      parseDownstreamConfig('[{"name":"s","command":"npx","args":"not-an-array"}]'),
    ).toThrow(/SPHYR_DOWNSTREAM\[0\]\.args/);
  });

  it('throws message containing field path for env: string', () => {
    expect(() =>
      parseDownstreamConfig('[{"name":"s","command":"npx","args":[],"env":"foo"}]'),
    ).toThrow(/SPHYR_DOWNSTREAM\[0\]\.env/);
  });
});

describe('parseDownstreamConfig — min(1) empty-string violations', () => {
  it('throws must-not-be-empty for empty command', () => {
    expect(() =>
      parseDownstreamConfig('[{"name":"s","command":"","args":[]}]'),
    ).toThrow('SPHYR_DOWNSTREAM[0].command must not be empty (server name: "s")');
  });

  it('throws must-not-be-empty for empty name (serverName falls back to "(unknown)")', () => {
    expect(() =>
      parseDownstreamConfig('[{"name":"","command":"npx","args":[]}]'),
    ).toThrow('SPHYR_DOWNSTREAM[0].name must not be empty (server name: "(unknown)")');
  });
});

describe('parseDownstreamConfig — array-element type violations', () => {
  it('throws field-path message for args: number[] without echoing values', () => {
    const fn = () => parseDownstreamConfig('[{"name":"s","command":"npx","args":[1,2]}]');
    expect(fn).toThrow(/SPHYR_DOWNSTREAM\[0\]\.args/);
    let err: Error | undefined;
    try { fn(); } catch (e) { err = e as Error; }
    expect(err?.message).not.toContain('"1"');
    expect(err?.message).not.toContain('"2"');
  });
});

describe('parseDownstreamConfig — secret redaction', () => {
  it('does not echo env token value when a different field fails', () => {
    const secret = 'sk_live_AAAA_BBBB_CCCC_TOPSECRET';
    const payload = `[{"name":"x","args":[],"env":{"TOKEN":"${secret}"}}]`;
    let err: Error | undefined;
    try { parseDownstreamConfig(payload); } catch (e) { err = e as Error; }
    expect(err).toBeDefined();
    expect(err?.message).toMatch(/SPHYR_DOWNSTREAM\[0\]\.command/);
    expect(err?.message).not.toContain(secret);
  });

  it('does not echo numeric env value when env fails schema', () => {
    const payload = '[{"name":"x","command":"npx","args":[],"env":{"AMOUNT":12345}}]';
    let err: Error | undefined;
    try { parseDownstreamConfig(payload); } catch (e) { err = e as Error; }
    expect(err).toBeDefined();
    expect(err?.message).not.toContain('12345');
  });
});

describe('parseDownstreamConfig — array bounds', () => {
  it('accepts an array of exactly 50 entries', () => {
    const entries = Array.from({ length: 50 }, (_, i) => ({ name: `s${i}`, command: 'npx', args: [] }));
    expect(() => parseDownstreamConfig(JSON.stringify(entries))).not.toThrow();
  });

  it('throws for an array of 51 entries', () => {
    const entries = Array.from({ length: 51 }, (_, i) => ({ name: `s${i}`, command: 'npx', args: [] }));
    expect(() => parseDownstreamConfig(JSON.stringify(entries))).toThrow(
      'SPHYR_DOWNSTREAM must contain at most 50 server configs',
    );
  });
});

describe('parseDownstreamConfig — multiple issues, only first reported', () => {
  it('reports only the first failing entry index when two entries fail', () => {
    const payload =
      '[{"name":"a","args":[]},{"name":"b","args":[]}]';
    let err: Error | undefined;
    try { parseDownstreamConfig(payload); } catch (e) { err = e as Error; }
    expect(err?.message).toMatch(/\[0\]/);
    expect(err?.message).not.toMatch(/\[1\]/);
  });
});

describe('parseDownstreamConfig — command path traversal and null byte rejection', () => {
  it('rejects command starting with ../', () => {
    expect(() =>
      parseDownstreamConfig('[{"name":"s","command":"../../etc/evil","args":[]}]'),
    ).toThrow(/SPHYR_DOWNSTREAM\[0\]\.command must not contain path traversal/);
  });

  it('rejects command with embedded .. segment', () => {
    expect(() =>
      parseDownstreamConfig('[{"name":"s","command":"valid/../evil","args":[]}]'),
    ).toThrow(/SPHYR_DOWNSTREAM\[0\]\.command must not contain path traversal/);
  });

  it('rejects command ending with /..', () => {
    expect(() =>
      parseDownstreamConfig('[{"name":"s","command":"valid/..","args":[]}]'),
    ).toThrow(/SPHYR_DOWNSTREAM\[0\]\.command must not contain path traversal/);
  });

  it('rejects command that is exactly ..', () => {
    expect(() =>
      parseDownstreamConfig('[{"name":"s","command":"..","args":[]}]'),
    ).toThrow(/SPHYR_DOWNSTREAM\[0\]\.command must not contain path traversal/);
  });

  it('rejects command containing a null byte', () => {
    // Use   escape so JSON.parse produces a string with a real null byte
    expect(() =>
      parseDownstreamConfig('[{"name":"s","command":"cmd\\u0000evil","args":[]}]'),
    ).toThrow(/SPHYR_DOWNSTREAM\[0\]\.command must not contain path traversal/);
  });

  it('accepts a plain command name (no path)', () => {
    expect(() =>
      parseDownstreamConfig('[{"name":"s","command":"npx","args":[]}]'),
    ).not.toThrow();
  });

  it('accepts an absolute path command', () => {
    expect(() =>
      parseDownstreamConfig('[{"name":"s","command":"/usr/local/bin/node","args":[]}]'),
    ).not.toThrow();
  });

  it('accepts a relative command starting with ./ (not traversal)', () => {
    expect(() =>
      parseDownstreamConfig('[{"name":"s","command":"./local-server","args":[]}]'),
    ).not.toThrow();
  });

  it('error message does not echo the malicious command value', () => {
    const evil = '../../etc/secret';
    let err: Error | undefined;
    try {
      parseDownstreamConfig(`[{"name":"s","command":"${evil}","args":[]}]`);
    } catch (e) { err = e as Error; }
    expect(err).toBeDefined();
    // Value-blind: the path must not appear verbatim in the error
    expect(err?.message).not.toContain(evil);
  });
});

describe('parseAllowedTools — SPHYR_ALLOWED_TOOLS (WP7)', () => {
  it('returns undefined when the variable is unset (no tool grants, today\'s behaviour)', () => {
    expect(parseAllowedTools(undefined)).toBeUndefined();
  });

  it('parses a comma list, trimming entries', () => {
    expect(parseAllowedTools('echo__echo_tool, files__read_file')).toEqual(['echo__echo_tool', 'files__read_file']);
  });

  it('parses a JSON array', () => {
    expect(parseAllowedTools('["a__b","c__d"]')).toEqual(['a__b', 'c__d']);
  });

  it('keeps case as given (matching is case-sensitive)', () => {
    expect(parseAllowedTools('Echo__Tool')).toEqual(['Echo__Tool']);
  });

  it('de-duplicates and keeps first-seen order', () => {
    expect(parseAllowedTools('b__x,a__y,b__x')).toEqual(['b__x', 'a__y']);
  });

  it('treats a set-but-empty value as an empty list, not as unset (fail closed)', () => {
    expect(parseAllowedTools('')).toEqual([]);
    expect(parseAllowedTools('   ')).toEqual([]);
    expect(parseAllowedTools(' , ,')).toEqual([]);
    expect(parseAllowedTools('[]')).toEqual([]);
  });

  it('drops blank segments in a comma list', () => {
    expect(parseAllowedTools('a__b,,c__d,')).toEqual(['a__b', 'c__d']);
  });

  it('rejects invalid JSON with a stable message', () => {
    expect(() => parseAllowedTools('["a__b"')).toThrow('SPHYR_ALLOWED_TOOLS is not valid JSON');
  });

  it('rejects a JSON array containing a non-string', () => {
    expect(() => parseAllowedTools('["a__b", 3]')).toThrow('SPHYR_ALLOWED_TOOLS entries must be strings');
  });

  it('rejects an empty string entry in a JSON array', () => {
    expect(() => parseAllowedTools('["a__b", ""]')).toThrow('SPHYR_ALLOWED_TOOLS entries must not be empty');
  });

  it('rejects an entry with a control character', () => {
    expect(() => parseAllowedTools('["a__b\\nc"]')).toThrow('must not contain control characters');
  });

  it('rejects an entry over 256 characters', () => {
    expect(() => parseAllowedTools('x'.repeat(257))).toThrow('at most 256 characters');
  });

  it('rejects more than 1000 entries', () => {
    const many = Array.from({ length: 1001 }, (_, i) => `t${i}`).join(',');
    expect(() => parseAllowedTools(many)).toThrow('at most 1000 tool names');
  });
});
