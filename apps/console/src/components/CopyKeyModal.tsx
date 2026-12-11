import { useState } from 'react';
import { toast } from 'sonner';
import { Dialog, DialogContent, DialogTitle, DialogDescription } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Copy, Check } from 'lucide-react';

interface CopyKeyModalProps {
  open: boolean;
  credential: string;
  isFirstKey: boolean;
  isCli: boolean;
  onClose: () => void;
}

export function CopyKeyModal({ open, credential, isFirstKey, isCli, onClose }: Readonly<CopyKeyModalProps>) {
  const [copiedCredential, setCopiedCredential] = useState(false);

  const handleCopyCredential = async () => {
    try {
      await navigator.clipboard.writeText(`SPHYR_CREDENTIAL=${credential}`);
      setCopiedCredential(true);
      setTimeout(() => setCopiedCredential(false), 2000);
    } catch {
      toast.error('Clipboard unavailable — please copy manually.');
    }
  };

  const snippet = `import { autoInstrument } from '@sphyr/sdk';

// One line at startup — all fetch() calls are now signed and audited
autoInstrument();

// Your agent code — no changes needed:
const response = await fetch('https://api.example.com/data');`;

  return (
    <Dialog
      open={open}
      onOpenChange={(v) => {
        if (!v) onClose();
      }}
    >
      <DialogContent
        className="sm:max-w-2xl overflow-y-auto max-h-[90vh]"
        onInteractOutside={(e) => {
          if (isCli) e.preventDefault();
        }}
      >
        <DialogTitle className="text-2xl font-semibold">Your credential is ready</DialogTitle>
        <DialogDescription>
          {isCli ? 'Paste this into your terminal to finish setup.' : 'Copy this now — it will not be shown again.'}
        </DialogDescription>

        {/* Single credential field (per CRED-07) */}
        <div className="space-y-1 mt-4">
          <p className="text-sm font-medium">Credential</p>
          <div className="flex items-center gap-2">
            <div className="font-mono text-sm bg-muted rounded-md px-4 py-3 break-all select-all flex-1">{credential}</div>
            <Button variant="ghost" size="icon" onClick={() => void handleCopyCredential()} aria-label="Copy credential">
              {copiedCredential ? <Check className="size-4" /> : <Copy className="size-4" />}
            </Button>
          </div>
          <p className="text-xs text-muted-foreground">Set as <code>SPHYR_CREDENTIAL</code> in your environment.</p>
        </div>

        {/* Copy as env var */}
        <Button className="w-full mt-4" onClick={() => void handleCopyCredential()}>
          {copiedCredential ? 'Copied!' : 'Copy SPHYR_CREDENTIAL to clipboard'}
        </Button>

        {isFirstKey && <p className="text-xs text-muted-foreground mt-2">1,000 free credits added to your account.</p>}
        <p className="text-xs text-muted-foreground mt-1">
          Store this safely — rotate before committing to version control.
        </p>

        {/* Next-steps code snippet */}
        <div className="mt-6 space-y-3">
          <p className="text-sm font-medium">Quick start</p>
          <pre className="text-sm font-mono bg-muted rounded-md p-4 whitespace-pre-wrap break-all max-w-full">{snippet}</pre>
          <a
            href="https://sphyr.io/docs"
            target="_blank"
            rel="noopener noreferrer"
            className="text-sm text-muted-foreground hover:text-foreground"
          >
            View quickstart docs →
          </a>

          <a
            href="https://sphyr.io/docs/quickstart"
            target="_blank"
            rel="noopener noreferrer"
            className="text-sm text-muted-foreground hover:text-foreground"
          >
            Python? See quickstart →
          </a>
        </div>

        <button className="text-sm text-muted-foreground hover:text-foreground mt-4 mx-auto block" onClick={onClose}>
          Done
        </button>
      </DialogContent>
    </Dialog>
  );
}
