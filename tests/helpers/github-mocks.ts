// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Shared GitHub OAuth mock helper.
 *
 * Registers fetchMock interceptors for the full GitHub OAuth success path:
 *   1. POST https://github.com/login/oauth/access_token — token exchange
 *   2. GET  https://api.github.com/user                 — user profile
 *   3. GET  https://api.github.com/user/emails          — verified primary email
 *
 * Usage:
 *   import { mockGithubSuccess } from '../helpers/github-mocks';
 *   mockGithubSuccess(12345, 'someuser', 'token_suffix');
 *   mockGithubSuccess(12345, 'someuser', 'token_suffix', { name: 'Alice', email: 'alice@example.com' });
 */

import { fetchMock } from './fetch-mock';

export interface MockGithubOptions {
  name?: string;
  email?: string;
}

export function mockGithubSuccess(
  githubId: number,
  githubLogin: string,
  tokenSuffix: string,
  options: MockGithubOptions = {},
): void {
  const name = options.name ?? 'Test User';
  const email = options.email ?? 'test@example.com';

  fetchMock
    .get('https://github.com')
    .intercept({ path: '/login/oauth/access_token', method: 'POST' })
    .reply(200, JSON.stringify({ access_token: `gho_${tokenSuffix}` }), {
      headers: { 'Content-Type': 'application/json' },
    });

  fetchMock
    .get('https://api.github.com')
    .intercept({ path: '/user', method: 'GET' })
    .reply(
      200,
      JSON.stringify({
        id: githubId,
        login: githubLogin,
        name,
        email,
        avatar_url: `https://avatars.githubusercontent.com/u/${githubId}`,
      }),
      { headers: { 'Content-Type': 'application/json' } },
    );

  fetchMock
    .get('https://api.github.com')
    .intercept({ path: '/user/emails', method: 'GET' })
    .reply(200, JSON.stringify([{ email, primary: true, verified: true }]), {
      headers: { 'Content-Type': 'application/json' },
    });
}
