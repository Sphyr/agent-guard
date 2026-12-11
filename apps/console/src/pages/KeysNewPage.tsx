import { useState, useEffect } from 'react';
import { useSearchParams, useNavigate } from 'react-router';
import { Skeleton } from '@/components/ui/skeleton';
import { KeysTable } from '@/components/KeysTable';
import { CopyKeyModal } from '@/components/CopyKeyModal';
import { consoleApi } from '@/lib/api';
import { useKeys } from '@/hooks/useKeys';

export default function KeysNewPage() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const fromCli = searchParams.get('from') === 'cli';
  const { keys, error, reload, isLoading } = useKeys();
  const [copyModal, setCopyModal] = useState<{ credential: string; isFirstKey: boolean } | null>(null);
  const [autoCreating, setAutoCreating] = useState(false);
  const [autoCreateDone, setAutoCreateDone] = useState(false);
  const [autoCreateError, setAutoCreateError] = useState(false);

  // Flow A: CLI-initiated, no existing keys → auto-create "default" key
  useEffect(() => {
    if (!fromCli || isLoading || autoCreating || autoCreateDone) return;
    const activeKeys = keys?.filter((k) => k.revoked_at === null) ?? [];
    if (activeKeys.length === 0 && keys !== null) {
      setAutoCreating(true);
      consoleApi
        .createKey('default')
        .then((res) => {
          setCopyModal({ credential: res.credential, isFirstKey: res.is_first_key });
          void reload();
        })
        .catch(() => {
          setAutoCreateError(true);
        })
        .finally(() => {
          setAutoCreating(false);
          setAutoCreateDone(true);
        });
    } else if (activeKeys.length > 0) {
      // Returning user — show existing keys
      setAutoCreateDone(true);
    }
  }, [fromCli, keys, isLoading, autoCreating, autoCreateDone, reload]);

  // Non-CLI flow: redirect to dashboard inside useEffect to avoid calling
  // navigate() as a side-effect during render (violates React rules; causes
  // double-navigation in React 18 strict mode and concurrent rendering).
  useEffect(() => {
    if (!fromCli) {
      void navigate('/overview', { replace: true });
    }
  }, [fromCli, navigate]);

  if (!fromCli) return null;

  if (isLoading || autoCreating) {
    return (
      <div className="flex flex-col items-center justify-center py-20 gap-4">
        <Skeleton className="h-8 w-48" />
        <p className="text-sm text-muted-foreground">Setting up your API key...</p>
      </div>
    );
  }

  const activeKeys = keys?.filter((k) => k.revoked_at === null) ?? [];

  // Returning user: show existing keys with instruction to create new key if needed
  if (activeKeys.length > 0 && !copyModal) {
    return (
      <div>
        <p className="text-sm text-muted-foreground mb-6">
          You already have API keys. Create a new key or use an existing one to finish setup.
        </p>
        <KeysTable
          keys={keys}
          error={error}
          isLoading={false}
          onRevoke={() => {}}
          onCreate={() => void navigate('/overview')}
        />
      </div>
    );
  }

  if (autoCreateDone && !copyModal && activeKeys.length === 0 && autoCreateError) {
    return (
      <div className="flex flex-col items-center justify-center py-20 gap-4">
        <p className="text-sm text-destructive">Failed to create your default API key. Please try again.</p>
        <button
          className="text-sm underline text-muted-foreground"
          onClick={() => {
            setAutoCreateError(false);
            setAutoCreateDone(false);
          }}
        >
          Retry
        </button>
      </div>
    );
  }

  return (
    <div>
      {copyModal && (
        <CopyKeyModal
          open={true}
          credential={copyModal.credential}
          isFirstKey={copyModal.isFirstKey}
          isCli={true}
          onClose={() => {
            setCopyModal(null);
            void navigate('/overview', { replace: true });
          }}
        />
      )}
    </div>
  );
}
