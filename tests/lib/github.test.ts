import { describe, it, expect, beforeAll, afterEach, afterAll } from 'vitest';
import { fetchGithubUserWithEmail } from '../../src/lib/github';
import { SphyrError } from '../../src/lib/server-error';
import { fetchMock } from '../helpers/fetch-mock';

const GITHUB_API = 'https://api.github.com';

const USER_PAYLOAD = {
  id: 12345,
  login: 'testuser',
  name: 'Test User',
  email: 'from-profile@example.com',
  avatar_url: 'https://avatars.githubusercontent.com/u/12345',
};

const EMAILS_PAYLOAD = [
  { email: 'secondary@example.com', primary: false, verified: true },
  { email: 'primary@example.com', primary: true, verified: true },
];

describe('fetchGithubUserWithEmail', () => {
  beforeAll(() => {
    fetchMock.activate();
    fetchMock.disableNetConnect();
  });

  afterEach(() => {
    fetchMock.assertNoPendingInterceptors();
  });

  afterAll(() => {
    fetchMock.deactivate();
  });

  it('returns user with primary verified email from /user/emails', async () => {
    fetchMock.get(GITHUB_API).intercept({ path: '/user' }).reply(200, JSON.stringify(USER_PAYLOAD));
    fetchMock.get(GITHUB_API).intercept({ path: '/user/emails' }).reply(200, JSON.stringify(EMAILS_PAYLOAD));

    const user = await fetchGithubUserWithEmail('token123');

    expect(user.id).toBe(12345);
    expect(user.login).toBe('testuser');
    expect(user.email).toBe('primary@example.com');
  });

  it('falls back to profile email when /user/emails returns non-OK', async () => {
    fetchMock.get(GITHUB_API).intercept({ path: '/user' }).reply(200, JSON.stringify(USER_PAYLOAD));
    fetchMock.get(GITHUB_API).intercept({ path: '/user/emails' }).reply(403, '{"message":"forbidden"}');

    const user = await fetchGithubUserWithEmail('token123');

    expect(user.email).toBe('from-profile@example.com');
  });

  it('falls back to profile email when /user/emails has no primary+verified entry', async () => {
    const unverified = [{ email: 'unverified@example.com', primary: true, verified: false }];
    fetchMock.get(GITHUB_API).intercept({ path: '/user' }).reply(200, JSON.stringify(USER_PAYLOAD));
    fetchMock.get(GITHUB_API).intercept({ path: '/user/emails' }).reply(200, JSON.stringify(unverified));

    const user = await fetchGithubUserWithEmail('token123');

    expect(user.email).toBe('from-profile@example.com');
  });

  it('throws SphyrError GITHUB_USER_FETCH_FAILED when /user returns non-OK', async () => {
    fetchMock.get(GITHUB_API).intercept({ path: '/user' }).reply(401, '{"message":"Bad credentials"}');

    await expect(fetchGithubUserWithEmail('bad-token')).rejects.toMatchObject({
      code: 'GITHUB_USER_FETCH_FAILED',
    });
  });

  it('returns null email when profile email is null and emails endpoint errors', async () => {
    const noEmail = { ...USER_PAYLOAD, email: null };
    fetchMock.get(GITHUB_API).intercept({ path: '/user' }).reply(200, JSON.stringify(noEmail));
    fetchMock.get(GITHUB_API).intercept({ path: '/user/emails' }).replyWithError('network failure');

    const user = await fetchGithubUserWithEmail('token123');

    expect(user.email).toBeNull();
  });
});
