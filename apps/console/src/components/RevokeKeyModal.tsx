import { useState } from 'react';
import { Dialog, DialogContent, DialogTitle, DialogDescription } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { consoleApi } from '@/lib/api';

interface RevokeKeyModalProps {
  open: boolean;
  keyId: string;
  keyName: string;
  onClose: () => void;
  onRevoked: () => void;
}

export function RevokeKeyModal({ open, keyId, keyName, onClose, onRevoked }: Readonly<RevokeKeyModalProps>) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [typedName, setTypedName] = useState('');

  const confirmed = typedName === keyName;

  const handleRevoke = async () => {
    if (!confirmed) return;
    setLoading(true);
    setError(null);
    try {
      await consoleApi.revokeKey(keyId);
      onRevoked();
    } catch (err) {
      setError(err instanceof Error ? (err.message?.slice(0, 100) ?? 'An error occurred') : 'Revocation failed. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  const handleClose = () => {
    setError(null);
    setLoading(false);
    setTypedName('');
    onClose();
  };

  return (
    <Dialog open={open} onOpenChange={(v) => { if (!v) handleClose(); }}>
      <DialogContent>
        <DialogTitle>Revoke key?</DialogTitle>
        <DialogDescription>
          This will immediately invalidate &ldquo;{keyName}&rdquo;. Any agents using this key will be blocked. This
          cannot be undone.
        </DialogDescription>
        <div className="mt-3">
          <Label htmlFor="revoke-confirm" className="text-sm">
            Type <span className="font-mono font-medium">{keyName}</span> to confirm
          </Label>
          <Input
            id="revoke-confirm"
            className="mt-1.5"
            value={typedName}
            onChange={(e) => setTypedName(e.target.value)}
            placeholder={keyName}
            autoComplete="off"
            data-testid="revoke-confirm-input"
          />
        </div>
        {error && <p className="text-sm text-destructive mt-2">{error}</p>}
        <div className="flex justify-end gap-2 mt-4">
          <Button variant="outline" onClick={handleClose} disabled={loading}>
            Cancel
          </Button>
          <Button variant="destructive" onClick={() => void handleRevoke()} disabled={loading || !confirmed} data-testid="revoke-confirm-button">
            {loading ? 'Revoking...' : 'Revoke key'}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
