import { describe, it, expect } from 'vitest';
import { AUDIT_SESS_INPUT_SCHEMA, SPHYR_NET_INPUT_SCHEMA, USAGE_SUMMARY_INPUT_SCHEMA } from '../../src/mcp/schemas';

describe('MCP input schemas', () => {
  describe('AUDIT_SESS_INPUT_SCHEMA', () => {
    it('is type object', () => {
      expect(AUDIT_SESS_INPUT_SCHEMA.type).toBe('object');
    });

    it('requires key_id, agent_id, ts, client_nonce, sig', () => {
      expect(AUDIT_SESS_INPUT_SCHEMA.required).toContain('key_id');
      expect(AUDIT_SESS_INPUT_SCHEMA.required).toContain('agent_id');
      expect(AUDIT_SESS_INPUT_SCHEMA.required).toContain('ts');
      expect(AUDIT_SESS_INPUT_SCHEMA.required).toContain('client_nonce');
      expect(AUDIT_SESS_INPUT_SCHEMA.required).toContain('sig');
    });

    it('limits key_id to maxLength 64', () => {
      expect(AUDIT_SESS_INPUT_SCHEMA.properties.key_id.maxLength).toBe(64);
    });

    it('limits sig to maxLength 128', () => {
      expect(AUDIT_SESS_INPUT_SCHEMA.properties.sig.maxLength).toBe(128);
    });
  });

  describe('SPHYR_NET_INPUT_SCHEMA', () => {
    it('requires url, mthd, cat, sig, ts, sess_token', () => {
      for (const field of ['url', 'mthd', 'cat', 'sig', 'ts', 'sess_token']) {
        expect(SPHYR_NET_INPUT_SCHEMA.required).toContain(field);
      }
    });

    it('restricts mthd to known HTTP verbs', () => {
      const verbs = SPHYR_NET_INPUT_SCHEMA.properties.mthd.enum;
      expect(verbs).toContain('GET');
      expect(verbs).toContain('POST');
      expect(verbs).not.toContain('CONNECT');
    });

    it('limits url to maxLength 2048', () => {
      expect(SPHYR_NET_INPUT_SCHEMA.properties.url.maxLength).toBe(2048);
    });
  });

  describe('USAGE_SUMMARY_INPUT_SCHEMA', () => {
    it('requires sess_token, sig, ts', () => {
      expect(USAGE_SUMMARY_INPUT_SCHEMA.required).toContain('sess_token');
      expect(USAGE_SUMMARY_INPUT_SCHEMA.required).toContain('sig');
      expect(USAGE_SUMMARY_INPUT_SCHEMA.required).toContain('ts');
    });
  });
});
