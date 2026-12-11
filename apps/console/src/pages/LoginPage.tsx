// apps/console/src/pages/LoginPage.tsx
import type { CSSProperties } from 'react';
import { useSearchParams } from 'react-router';

const OAUTH_URL = '/v1/console/auth/github';

const WORDMARK =
  'data:image/svg+xml,%3C%3Fxml%20version%3D%221.0%22%20encoding%3D%22UTF-8%22%3F%3E%3Csvg%20id%3D%22Layer_1%22%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20xmlns%3Axlink%3D%22http%3A%2F%2Fwww.w3.org%2F1999%2Fxlink%22%20viewBox%3D%220%200%20160.7%2086.65%22%3E%3Cdefs%3E%3Cstyle%3Epath%7Bfill%3A%23ffffff%3B%7D%3C%2Fstyle%3E%3C%2Fdefs%3E%3Cdefs%3E%3CclipPath%20id%3D%22clippath%22%3E%3Crect%20class%3D%22cls-1%22%20x%3D%226.61%22%20y%3D%223.81%22%20width%3D%22147.48%22%20height%3D%2280%22%3E%3C%2Frect%3E%3C%2FclipPath%3E%3CclipPath%20id%3D%22clippath-1%22%3E%3Crect%20class%3D%22cls-1%22%20x%3D%22121.11%22%20y%3D%222.84%22%20width%3D%2231.87%22%20height%3D%2226.24%22%3E%3C%2Frect%3E%3C%2FclipPath%3E%3C%2Fdefs%3E%3Cg%20id%3D%22Group_167%22%20transform%3D%22translate(0%200.564)%22%3E%3Cg%20id%3D%22Group_166%22%3E%3Cg%20class%3D%22cls-2%22%3E%3Cg%20id%3D%22Group_165%22%3E%3Cpath%20id%3D%22Path_146%22%20class%3D%22cls-4%22%20d%3D%22M27.54%2C40.46c.06-3.28-2.56-5.98-5.84-6.04-3.28-.06-5.98%2C2.56-6.04%2C5.84%2C0%2C.07%2C0%2C.13%2C0%2C.2%2C0%2C3.53%2C2.79%2C5.34%2C5.94%2C5.91l.1%2C.02c3.79%2C.64%2C7.56%2C1.52%2C10.4%2C4.32%2C5.91%2C5.8%2C5.99%2C15.29%2C.19%2C21.2-5.8%2C5.91-15.29%2C5.99-21.2%2C.19-2.87-2.82-4.49-6.68-4.49-10.71h3.44c0%2C6.38%2C5.17%2C11.54%2C11.55%2C11.54%2C6.38%2C0%2C11.54-5.17%2C11.54-11.55%2C0-3.98-2.05-7.67-5.43-9.78-2.14-1.1-4.49-1.73-6.89-1.85-4.79-.5-8.46-4.47-8.6-9.28%2C.07-5.18%2C4.32-9.32%2C9.5-9.25%2C5.08%2C.07%2C9.18%2C4.17%2C9.25%2C9.25h-3.43Z%22%3E%3C%2Fpath%3E%3Cpath%20id%3D%22Path_147%22%20class%3D%22cls-4%22%20d%3D%22M106.58%2C67h-3.43v-13.27c0-6.38-5.17-11.55-11.55-11.55s-11.55%2C5.17-11.55%2C11.55v13.27h-3.44V27.21h3.43v16.98c5.27-6.38%2C14.71-7.28%2C21.09-2.01%2C3.45%2C2.85%2C5.44%2C7.08%2C5.44%2C11.55v13.27Z%22%3E%3C%2Fpath%3E%3Cpath%20id%3D%22Path_148%22%20class%3D%22cls-4%22%20d%3D%22M142.54%2C67.05h-3.44v-13.27c0-8.28%2C6.71-14.98%2C14.99-14.99v3.44c-6.37%2C.01-11.53%2C5.17-11.54%2C11.54v13.28Z%22%3E%3C%2Fpath%3E%3Cpath%20id%3D%22Path_149%22%20class%3D%22cls-4%22%20d%3D%22M56.14%2C38.74c-8.28%2C0-14.98%2C6.71-14.99%2C14.99v25.92h3.44v-16.38c5.27%2C6.39%2C14.71%2C7.3%2C21.1%2C2.03%2C6.39-5.27%2C7.3-14.71%2C2.03-21.1-2.85-3.46-7.1-5.46-11.59-5.45m0%2C26.53c-6.38%2C0-11.54-5.17-11.54-11.54s5.17-11.54%2C11.54-11.54%2C11.54%2C5.17%2C11.54%2C11.54h0c0%2C6.37-5.17%2C11.53-11.54%2C11.54%22%3E%3C%2Fpath%3E%3Cpath%20id%3D%22Path_150%22%20class%3D%22cls-4%22%20d%3D%22M132.95%2C41.66l-10.4%2C19.81-10.4-19.81-3.04%2C1.6%2C11.5%2C21.92-8.94%2C17.04%2C3.04%2C1.6%2C21.28-40.56-3.04-1.6Z%22%3E%3C%2Fpath%3E%3C%2Fg%3E%3C%2Fg%3E%3C%2Fg%3E%3Cg%20id%3D%22Group_277%22%20transform%3D%22translate(66.453%20-0.563)%22%3E%3Cg%20class%3D%22cls-5%22%3E%3Cg%20id%3D%22Group_277-2%22%20transform%3D%22translate(0%200)%22%3E%3Cpath%20id%3D%22Path_380%22%20class%3D%22cls-3%22%20d%3D%22M152.98%2C15.56c0%2C6.47-4.86%2C11.9-11.28%2C12.63h0c-.47%2C.06-.95%2C.09-1.43%2C.09-.24%2C0-.48%2C0-.72-.02-1.81-.1-3.57-.58-5.17-1.43%2C.4-.51%2C.71-1.09%2C.91-1.71%2C.12-.36%2C.2-.73%2C.25-1.1l.03-.06c.73%2C.41%2C1.52%2C.73%2C2.33%2C.94%2C.48%2C.12%2C.98%2C.2%2C1.47%2C.25%2C.29%2C.03%2C.59%2C.04%2C.88%2C.04%2C.48%2C0%2C.97-.04%2C1.45-.11%2C0%2C0%2C.01%2C0%2C.01%2C0h0c5.25-.81%2C8.86-5.73%2C8.04-10.99-.64-4.15-3.9-7.41-8.06-8.05h0c-.48-.07-.96-.1-1.44-.11-.67%2C0-1.33%2C.07-1.98%2C.21-5.2%2C1.1-8.53%2C6.2-7.43%2C11.41%2C.19%2C.88%2C.5%2C1.73%2C.92%2C2.53l.05%2C.11c1.71%2C2.7%2C.9%2C6.27-1.8%2C7.98-.52%2C.33-1.08%2C.57-1.68%2C.72h-.01c-.47%2C.13-.95%2C.19-1.43%2C.19-.38%2C0-.76-.04-1.13-.11-3.14-.62-5.18-3.66-4.56-6.8%2C.22-1.12%2C.77-2.15%2C1.57-2.95%2C.58-.59%2C1.28-1.05%2C2.05-1.35%2C0%2C.05%2C.02%2C.11%2C.02%2C.16h0c.18%2C.97%2C.47%2C1.92%2C.87%2C2.82-1.35%2C.65-1.91%2C2.26-1.27%2C3.61%2C.65%2C1.35%2C2.26%2C1.91%2C3.61%2C1.27%2C1.35-.65%2C1.91-2.26%2C1.27-3.61-.04-.08-.08-.17-.13-.25l-.05-.07-.15-.28c-.12-.22-.24-.45-.34-.69v-.02c-.43-.95-.74-1.94-.93-2.96h0c-.14-.76-.2-1.52-.2-2.29%2C.01-6.19%2C4.46-11.47%2C10.56-12.53h.01c.71-.13%2C1.43-.19%2C2.15-.19%2C.48%2C0%2C.96%2C.03%2C1.44%2C.09h0c6.43%2C.73%2C11.28%2C6.16%2C11.29%2C12.63%22%3E%3C%2Fpath%3E%3C%2Fg%3E%3C%2Fg%3E%3C%2Fg%3E%3C%2Fg%3E%3C%2Fsvg%3E';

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
  gap: '28px',
  width: '100%',
  maxWidth: '380px',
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
  alignItems: 'center',
  gap: '8px',
};

const headingStyle: CSSProperties = {
  fontSize: '18px',
  fontWeight: 600,
  color: '#F2F4F7',
  letterSpacing: '-0.02em',
  marginBottom: '4px',
  textAlign: 'center',
};

const subtitleStyle: CSSProperties = {
  fontSize: '13px',
  color: '#A8AEB8',
  textAlign: 'center',
  lineHeight: 1.5,
  marginBottom: '12px',
};

const errorStyle: CSSProperties = {
  width: '100%',
  background: 'rgba(232,121,104,0.08)',
  border: '1px solid rgba(232,121,104,0.2)',
  borderRadius: '6px',
  padding: '10px 14px',
  fontSize: '12px',
  color: '#E87968',
  textAlign: 'center',
  marginBottom: '4px',
};

const githubBtnStyle: CSSProperties = {
  width: '100%',
  background: '#24292E',
  color: '#FFFFFF',
  border: '1px solid rgba(255,255,255,0.12)',
  borderRadius: '6px',
  fontSize: '14px',
  fontWeight: 500,
  padding: '10px 16px',
  display: 'flex',
  alignItems: 'center',
  justifyContent: 'center',
  gap: '8px',
  textDecoration: 'none',
  letterSpacing: '-0.01em',
};

const legalStyle: CSSProperties = {
  fontSize: '11px',
  color: 'rgba(168,174,184,0.5)',
  textAlign: 'center',
  lineHeight: 1.5,
  marginTop: '8px',
};

export default function LoginPage() {
  const [searchParams] = useSearchParams();
  const error = searchParams.get('error');
  const from = searchParams.get('from');
  const port = searchParams.get('port');
  const nextParam = searchParams.get('next');

  // Client-side next= validator with explicit open-redirect guards (defense-in-depth; ).
  // Must start with '/' AND NOT start with '//' (startsWith('//') guard defends against
  // //evil.com which would otherwise pass !includes('://')) AND NOT contain '://' (rejects
  // fully-qualified URLs like https://evil.com). Backend re-validates.
  const isValidNext =
    !!nextParam &&
    nextParam.startsWith('/') &&
    !nextParam.startsWith('//') && // REVIEWS MEDIUM 3: explicit //evil.com bypass guard
    !nextParam.includes('://');
  const validNext = isValidNext ? nextParam : null;

  const code = searchParams.get('code');
  const validFrom = from === 'cli' || from === 'device' ? from : null;
  const loginUrl =
    validFrom === 'cli'
      ? `${OAUTH_URL}?from=cli${port ? `&port=${encodeURIComponent(port)}` : ''}`
      : validFrom === 'device' && code
        ? `${OAUTH_URL}?from=device&code=${encodeURIComponent(code)}`
        : validNext
          ? `${OAUTH_URL}?next=${encodeURIComponent(validNext)}`
          : OAUTH_URL;

  return (
    <div style={pageStyle}>
      <div style={glowStyle} />
      <div style={innerStyle}>
        <img src={WORDMARK} alt="Sphyr" style={{ height: 32, width: 'auto' }} />
        <div style={cardStyle}>
          <h1 style={headingStyle}>Sign in to Console</h1>
          <p style={subtitleStyle}>Manage your API keys, rate limits, and usage analytics.</p>
          {error === 'github_failed' && (
            <div role="alert" style={errorStyle}>
              GitHub sign-in failed. Please try again.
            </div>
          )}
          {error === 'signups_closed' && (
            <div role="alert" style={errorStyle}>
              Sphyr is not accepting new accounts right now. Existing accounts can still sign in.
            </div>
          )}
          {error === 'rate_limited' && (
            <div role="alert" style={errorStyle}>
              Too many sign-up attempts from this network. Try again later, or restart <code>sphyr init</code>.
            </div>
          )}
          <a href={loginUrl} style={githubBtnStyle}>
            <svg
              width="18"
              height="18"
              viewBox="0 0 16 16"
              fill="white"
              xmlns="http://www.w3.org/2000/svg"
              aria-hidden="true"
            >
              <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z" />
            </svg>
            Continue with GitHub
          </a>
          <p style={legalStyle}>By continuing you agree to our Terms of Service and Privacy Policy.</p>
        </div>
      </div>
    </div>
  );
}
