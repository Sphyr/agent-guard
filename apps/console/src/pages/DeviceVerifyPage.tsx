// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr
import type { CSSProperties } from 'react';
import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router';
import { consoleApi, SessionExpiredError } from '@/lib/api';

// Client-side regex MATCHES the server-side regex in plan 05 (Gemini/Cursor consensus
// MEDIUM review). The server is the authoritative validator — this client-side check is
// UX-only (immediate feedback on typos, disable Authorize button on malformed input).
// A malicious caller bypassing this SPA can still POST any string, but the server-side
// regex in plan 05 rejects it with 400 INVALID_USER_CODE before any KV interaction.
// The server is the trust boundary; the client regex is NOT a security control.
const USER_CODE_REGEX = /^[A-Z2-9]{4}-[A-Z2-9]{4}$/;

type Status = 'idle' | 'approving' | 'success' | 'error';

const pageStyle: CSSProperties = {
  minHeight: '100vh',
  background: '#0E1013',
  backgroundImage: 'radial-gradient(rgba(255,255,255,0.045) 1px, transparent 1px)',
  backgroundSize: '24px 24px',
  display: 'flex',
  alignItems: 'center',
  justifyContent: 'center',
  position: 'relative',
  overflow: 'hidden',
  fontFamily: "'Geist Variable', ui-sans-serif, system-ui, sans-serif",
};

const glowStyle: CSSProperties = {
  position: 'absolute',
  bottom: '-60px',
  left: '50%',
  transform: 'translateX(-50%)',
  width: '320px',
  height: '220px',
  background: 'radial-gradient(ellipse, rgba(199,242,92,0.08) 0%, transparent 70%)',
  pointerEvents: 'none',
};

const innerStyle: CSSProperties = {
  position: 'relative',
  zIndex: 1,
  display: 'flex',
  flexDirection: 'column',
  alignItems: 'center',
  gap: '24px',
  maxWidth: '420px',
  width: '100%',
  padding: '40px 24px',
};

const cardStyle: CSSProperties = {
  width: '100%',
  background: '#14171B',
  border: '1px solid rgba(255,255,255,0.08)',
  borderRadius: '12px',
  padding: '32px 28px 28px',
  display: 'flex',
  flexDirection: 'column',
  gap: '16px',
};

const headingStyle: CSSProperties = {
  fontSize: '18px',
  fontWeight: 600,
  color: '#F2F4F7',
  letterSpacing: '-0.02em',
  margin: 0,
};

const subtitleStyle: CSSProperties = {
  fontSize: '13px',
  color: '#A8AEB8',
  lineHeight: 1.5,
  margin: 0,
};

const codeDisplayStyle: CSSProperties = {
  fontFamily: "'Geist Mono Variable', 'Geist Mono', ui-monospace, monospace",
  fontSize: '28px',
  letterSpacing: '0.15em',
  padding: '16px',
  background: 'rgba(255,255,255,0.04)',
  border: '1px solid rgba(255,255,255,0.1)',
  borderRadius: '8px',
  textAlign: 'center',
  color: '#F2F4F7',
};

const labelStyle: CSSProperties = {
  display: 'block',
  fontSize: '12px',
  color: '#A8AEB8',
  marginBottom: '8px',
};

const inputStyle: CSSProperties = {
  width: '100%',
  padding: '10px 14px',
  fontSize: '16px',
  fontFamily: "'Geist Mono Variable', 'Geist Mono', ui-monospace, monospace",
  background: 'rgba(255,255,255,0.04)',
  border: '1px solid rgba(255,255,255,0.1)',
  color: '#F2F4F7',
  borderRadius: '6px',
  boxSizing: 'border-box',
};

const errorStyle: CSSProperties = {
  padding: '10px 14px',
  background: 'rgba(232,121,104,0.08)',
  border: '1px solid rgba(232,121,104,0.2)',
  borderRadius: '6px',
  fontSize: '13px',
  color: '#E87968',
};

const successStyle: CSSProperties = {
  padding: '16px',
  background: 'rgba(92,199,100,0.08)',
  border: '1px solid rgba(92,199,100,0.2)',
  borderRadius: '6px',
  color: '#A8D8A8',
};

export default function DeviceVerifyPage() {
  const [searchParams] = useSearchParams();
  const queryCode = searchParams.get('code');

  // Pre-populate from ?code= if valid; otherwise start empty (manual entry)
  const [userCode] = useState<string>(() => {
    if (queryCode && USER_CODE_REGEX.test(queryCode)) {
      return queryCode;
    }
    return '';
  });
  const [manualEntry, setManualEntry] = useState<string>('');
  const [status, setStatus] = useState<Status>('idle');
  const [errorMsg, setErrorMsg] = useState<string>('');
  // REVIEW.md W-12: RFC 8628 §5.4 remote-phishing defense. Approving mints a
  // real API credential under the signed-in account and delivers it to whoever
  // started the device flow — so the page must (a) show WHOSE account is
  // granting, and (b) require an explicit "I started this" confirmation
  // instead of one-click approval of a pre-filled emailed link.
  const [accountLogin, setAccountLogin] = useState<string | null>(null);
  const [confirmedInitiated, setConfirmedInitiated] = useState(false);

  useEffect(() => {
    let cancelled = false;
    consoleApi
      .getMe()
      .then((me) => {
        if (!cancelled) setAccountLogin(me.github_login);
      })
      .catch(() => {
        // Not signed in — the approve flow redirects to /login on demand.
        if (!cancelled) setAccountLogin(null);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  // Validate ?code= on mount; if present-but-invalid, surface error immediately (ASVS V5.3.1)
  useEffect(() => {
    if (queryCode !== null && !USER_CODE_REGEX.test(queryCode)) {
      setStatus('error');
      setErrorMsg('Invalid device code. Check the code from your terminal and try again.');
    }
  }, [queryCode]);

  // The effective code is the pre-populated code or the manually entered code (uppercased for UX)
  const effectiveCode = userCode || manualEntry.toUpperCase();

  // UX-only validation — server re-validates authoritatively (server is the trust boundary)
  const canApprove =
    USER_CODE_REGEX.test(effectiveCode) && confirmedInitiated && status !== 'approving' && status !== 'success';

  async function handleApprove() {
    if (!USER_CODE_REGEX.test(effectiveCode)) {
      setStatus('error');
      setErrorMsg('Enter a valid device code in the format XXXX-XXXX.');
      return;
    }
    setStatus('approving');
    setErrorMsg('');
    try {
      // Uses the named consoleApi.approveDevice method added in Task 0.
      // Resolves to POST /v1/console/device/approve via apiFetch + API_BASE.
      // Follows the CliAuthPage pattern of consoleApi.createKey(name) — NOT a generic .post().
      //
      // Gemini/Cursor consensus MEDIUM review: even though USER_CODE_REGEX gates this call
      // client-side, the SERVER also re-validates. The client-side check is UX-only;
      // the server is the trust boundary. If the server rejects with 400 INVALID_USER_CODE,
      // the catch below surfaces a generic error message.
      const result = await consoleApi.approveDevice(effectiveCode);
      setStatus('success');
      if (result?.already_authorized) {
        setErrorMsg('This device was already authorized — your CLI should have received credentials already.');
      }
    } catch (err) {
      if (err instanceof SessionExpiredError) {
        // Pitfall 5: preserve the user_code through the OAuth round-trip.
        // LoginPage threads from=device&code= into the GitHub OAuth state so the
        // callback returns the user here after login — no manual re-navigation needed.
        window.location.href = `/login?from=device&code=${encodeURIComponent(effectiveCode)}`;
        return;
      }
      setStatus('error');
      setErrorMsg(err instanceof Error ? err.message : 'Authorization failed. Try again.');
    }
  }

  return (
    <div style={pageStyle}>
      <div style={glowStyle} />
      <div style={innerStyle}>
        <div style={cardStyle}>
          <h1 style={headingStyle}>Device Authorization</h1>
          <p style={subtitleStyle}>Authorize your CLI or IDE by confirming the code shown in your terminal.</p>

          {status !== 'success' && accountLogin && (
            <p style={{ ...subtitleStyle, color: '#F2F4F7' }} data-testid="device-account-identity">
              Signed in as <strong>{accountLogin}</strong> — approving grants an API credential that acts as this
              account and is billed to it.
            </p>
          )}

          {status !== 'success' && (
            <div
              role="note"
              style={{
                padding: '10px 14px',
                background: 'rgba(232,180,104,0.08)',
                border: '1px solid rgba(232,180,104,0.25)',
                borderRadius: '6px',
                fontSize: '13px',
                color: '#E8C088',
                lineHeight: 1.5,
              }}
            >
              <strong>Only continue if you started this request yourself</strong> (e.g. by running{' '}
              <code>sphyr login</code> in your own terminal). If someone sent you this link, do not approve it —
              they would receive a working credential for your account.
            </div>
          )}

          {status === 'success' && (
            <div role="status" style={successStyle}>
              <strong>Authorized.</strong>
              <p style={{ margin: '4px 0 0' }}>Return to your terminal — the CLI will continue automatically.</p>
              {errorMsg && (
                // I-12: surface the already_authorized replay notice — previously set
                // into state but never rendered in the success branch.
                <p style={{ margin: '8px 0 0', color: '#E8C088' }}>{errorMsg}</p>
              )}
            </div>
          )}

          {status !== 'success' && userCode && (
            <div>
              <span style={labelStyle}>Authorization code</span>
              <div style={codeDisplayStyle}>{userCode}</div>
            </div>
          )}

          {status !== 'success' && !userCode && (
            <div>
              <label htmlFor="manual-code" style={labelStyle}>
                Enter the code shown in your terminal:
              </label>
              <input
                id="manual-code"
                type="text"
                value={manualEntry}
                onChange={(e) => setManualEntry(e.target.value)}
                placeholder="XXXX-XXXX"
                style={inputStyle}
                autoComplete="off"
                spellCheck={false}
              />
            </div>
          )}

          {status === 'error' && (
            <div role="alert" style={errorStyle}>
              {errorMsg}
            </div>
          )}

          {status !== 'success' && (
            <label
              htmlFor="confirm-initiated"
              style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', fontSize: '13px', color: '#A8AEB8', cursor: 'pointer' }}
            >
              <input
                id="confirm-initiated"
                type="checkbox"
                checked={confirmedInitiated}
                onChange={(e) => setConfirmedInitiated(e.target.checked)}
                style={{ marginTop: '2px' }}
              />
              <span>I started this authorization request in my own terminal.</span>
            </label>
          )}

          {status !== 'success' && (
            <button
              onClick={handleApprove}
              disabled={!canApprove}
              style={{
                width: '100%',
                padding: '10px 16px',
                fontSize: '14px',
                fontWeight: 500,
                background: canApprove ? '#2a6cd6' : 'rgba(255,255,255,0.06)',
                color: canApprove ? '#fff' : '#666',
                border: '1px solid rgba(255,255,255,0.12)',
                borderRadius: '6px',
                cursor: canApprove ? 'pointer' : 'not-allowed',
                letterSpacing: '-0.01em',
              }}
            >
              {status === 'approving' ? 'Authorizing…' : 'Authorize'}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
