import { useState } from 'react';
import { Dialog, DialogContent, DialogTitle, DialogDescription } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { consoleApi } from '@/lib/api';

interface CreateKeyModalProps {
  open: boolean;
  onClose: () => void;
  onCreated: (keyId: string, key: string, name: string, isFirstKey: boolean, credential: string) => void;
}

export function CreateKeyModal({ open, onClose, onCreated }: Readonly<CreateKeyModalProps>) {
  const [name, setName] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleCreate = async () => {
    const trimmed = name.trim();
    if (!trimmed) return;
    setLoading(true);
    setError(null);
    try {
      const res = await consoleApi.createKey(trimmed);
      onCreated(res.key_id, res.key, res.name, res.is_first_key, res.credential);
      setName('');
    } catch (err) {
      setError(
        err instanceof Error ? (err.message?.slice(0, 100) ?? 'An error occurred') : 'Key creation failed. Please try again.',
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(v) => {
        if (!v) {
          setName('');
          setError(null);
          onClose();
        }
      }}
    >
      <DialogContent>
        <DialogTitle>Create API Key</DialogTitle>
        <DialogDescription>Give your key a name to identify it later.</DialogDescription>
        <div className="space-y-4 mt-4">
          <div className="space-y-2">
            <Label htmlFor="key-name">Key name</Label>
            <Input
              id="key-name"
              placeholder="e.g. staging-bot"
              value={name}
              onChange={(e) => setName(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !loading) void handleCreate();
              }}
            />
            {error && (
              <p className="text-sm text-destructive">
                {error}{' '}
                <a href="mailto:support@sphyr.io" className="underline">
                  Contact support
                </a>
              </p>
            )}
          </div>
          <Button className="w-full" disabled={!name.trim() || loading} onClick={() => void handleCreate()}>
            {loading ? 'Creating...' : 'Create key'}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
