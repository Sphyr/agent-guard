// The loopback CLI auth flow has been deprecated (RFC 8252 §8.2 — credentials
// MUST NOT appear in URI query components). Device authorization (RFC 8628)
// is now the only supported auth method for `sphyr init`.
//
// This page is kept alive so that users on old CLI versions get a clear message
// rather than a 404.

export default function CliAuthPage() {
  return (
    <div
      style={{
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
      }}
    >
      <div
        style={{
          position: 'absolute',
          bottom: '-60px',
          left: '50%',
          transform: 'translateX(-50%)',
          width: '320px',
          height: '220px',
          background: 'radial-gradient(ellipse, rgba(199,242,92,0.08) 0%, transparent 70%)',
          pointerEvents: 'none',
        }}
      />
      <div
        style={{
          position: 'relative',
          zIndex: 1,
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          gap: '16px',
          maxWidth: '420px',
          width: '100%',
          padding: '40px 24px',
          textAlign: 'center',
        }}
      >
        <h1
          style={{
            fontSize: '18px',
            fontWeight: 600,
            color: '#F2F4F7',
            letterSpacing: '-0.02em',
            margin: 0,
          }}
        >
          Loopback auth flow deprecated
        </h1>
        <p style={{ fontSize: '13px', color: '#A8AEB8', margin: 0, lineHeight: '1.6' }}>
          The loopback auth flow was removed for security (RFC 8252 §8.2 — credentials must not appear in URLs).
          <br /><br />
          Upgrade your CLI: <code style={{ color: '#C7F25C', background: 'rgba(199,242,92,0.08)', borderRadius: '4px', padding: '1px 5px' }}>npm install -g @sphyr/cli</code>
          <br />
          Then run <code style={{ color: '#C7F25C', background: 'rgba(199,242,92,0.08)', borderRadius: '4px', padding: '1px 5px' }}>sphyr guard init</code> again — you will see a short code to enter here instead of an automatic redirect.
        </p>
      </div>
    </div>
  );
}
