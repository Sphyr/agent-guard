import { describe, it, expect, afterEach } from 'vitest';
import { fetchMock } from './fetch-mock';

describe('fetchMock.deactivate()', () => {
  afterEach(() => {
    // Guard: ensure mock is always deactivated even if test throws
    fetchMock.deactivate();
  });

  it('sets lastReceivedInit to undefined after a fetch was intercepted', async () => {
    fetchMock.activate();
    fetchMock.get('https://example.com')
      .intercept({ path: '/test', method: 'GET' })
      .reply(200, 'ok');
    // Pass an explicit init so lastReceivedInit is set to a non-undefined value.
    await fetch('https://example.com/test', { method: 'GET', headers: { 'x-test': '1' } });
    expect(fetchMock.getLastReceivedInit()).toBeDefined();

    fetchMock.deactivate();
    expect(fetchMock.getLastReceivedInit()).toBeUndefined();
  });

  it('sets lastReceivedInit to undefined when deactivated with no prior fetch', () => {
    fetchMock.activate();
    expect(fetchMock.getLastReceivedInit()).toBeUndefined();
    fetchMock.deactivate();
    expect(fetchMock.getLastReceivedInit()).toBeUndefined();
  });
});
