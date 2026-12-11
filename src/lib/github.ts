// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

import { SphyrError } from './server-error';

export interface GithubUser {
  id: number;
  login: string;
  name: string | null;
  email: string | null;
  avatar_url: string;
}

interface GithubEmailEntry {
  email: string;
  primary: boolean;
  verified: boolean;
}

const GITHUB_HEADERS = (accessToken: string): HeadersInit => ({
  Authorization: `Bearer ${accessToken}`,
  'User-Agent': 'Sphyr',
  Accept: 'application/json',
});

export async function fetchGithubUserWithEmail(accessToken: string): Promise<GithubUser> {
  const userRes = await fetch('https://api.github.com/user', {
    headers: GITHUB_HEADERS(accessToken),
    signal: AbortSignal.timeout(10_000),
  });

  if (!userRes.ok) {
    throw new SphyrError('GITHUB_USER_FETCH_FAILED', { status: userRes.status });
  }

  const ghUser = (await userRes.json()) as Pick<GithubUser, 'id' | 'login' | 'name' | 'email' | 'avatar_url'>;

  let primaryEmail: string | null = ghUser.email ?? null;

  try {
    const emailsRes = await fetch('https://api.github.com/user/emails', {
      headers: GITHUB_HEADERS(accessToken),
      signal: AbortSignal.timeout(10_000),
    });
    if (emailsRes.ok) {
      const entries = (await emailsRes.json()) as GithubEmailEntry[];
      const primary = entries.find((e) => e.primary && e.verified);
      if (primary) primaryEmail = primary.email;
    }
  } catch {
    // fall back to ghUser.email — caller does not need to know why
  }

  return {
    id: ghUser.id,
    login: ghUser.login,
    name: ghUser.name ?? null,
    email: primaryEmail,
    avatar_url: ghUser.avatar_url,
  };
}
