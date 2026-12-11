import { describe, it, expect } from 'vitest';
import { SphyrError } from '../../src/lib/server-error';

describe('SphyrError', () => {
  it('sets name to SphyrError', () => {
    const err = new SphyrError('SOME_CODE');
    expect(err.name).toBe('SphyrError');
  });

  it('sets code from first argument', () => {
    const err = new SphyrError('FETCH_FAILED');
    expect(err.code).toBe('FETCH_FAILED');
  });

  it('sets message to the code (logger reads .code, not .message)', () => {
    const err = new SphyrError('MY_CODE');
    expect(err.message).toBe('MY_CODE');
  });

  it('stores context when provided', () => {
    const err = new SphyrError('INVALID', { field: 'enabled', value: 1 });
    expect(err.context).toEqual({ field: 'enabled', value: 1 });
  });

  it('context is undefined when not provided', () => {
    const err = new SphyrError('NO_CONTEXT');
    expect(err.context).toBeUndefined();
  });

  it('is an instance of Error', () => {
    expect(new SphyrError('X')).toBeInstanceOf(Error);
  });
});
