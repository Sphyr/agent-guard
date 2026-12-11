// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// H-04: Show-once webhook signing secret modal (Stripe show-once pattern).
// Displayed immediately after createWebhook() or rotateWebhookSecret() resolves.
// The secret is never retrievable from the API after this point.

import { useState } from 'react';
import { toast } from 'sonner';
import { Dialog, DialogClose, DialogContent, DialogTitle, DialogDescription } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Copy, Check, AlertTriangle } from 'lucide-react';

interface WebhookSecretModalProps {
  secret: string | null;
  onClose: () => void;
}

export function WebhookSecretModal({ secret, onClose }: Readonly<WebhookSecretModalProps>) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    if (!secret) return;
    try {
      await navigator.clipboard.writeText(secret);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      toast.error('Clipboard unavailable — please copy manually.');
    }
  };

  return (
    <Dialog
      open={secret !== null}
      onOpenChange={(v) => {
        if (!v) onClose();
      }}
    >
      <DialogContent
        className="sm:max-w-lg"
        showCloseButton={false}
        onInteractOutside={(e) => e.preventDefault()}
      >
        <DialogTitle className="text-2xl font-semibold">Webhook signing secret</DialogTitle>
        <DialogDescription>
          Copy this now — it will not be shown again.
        </DialogDescription>

        {/* Warning banner */}
        <div className="flex items-start gap-3 mt-4 p-3 rounded-md bg-amber-50 border border-amber-200 dark:bg-amber-950/30 dark:border-amber-800">
          <AlertTriangle className="size-4 text-amber-600 dark:text-amber-400 mt-0.5 flex-shrink-0" aria-hidden="true" />
          <p className="text-sm text-amber-800 dark:text-amber-300">
            Save this now — this secret will not be shown again. Use it to verify the{' '}
            <code className="font-mono text-xs bg-amber-100 dark:bg-amber-900 rounded px-1">X-Sphyr-Signature</code>{' '}
            header on incoming webhook deliveries.
          </p>
        </div>

        {/* Secret display */}
        <div className="space-y-1 mt-4">
          <p className="text-sm font-medium">Signing Secret</p>
          <div className="flex items-center gap-2">
            <div className="font-mono text-sm bg-muted rounded-md px-4 py-3 break-all select-all flex-1">
              {secret ?? ''}
            </div>
            <Button
              variant="ghost"
              size="icon"
              onClick={() => void handleCopy()}
              aria-label="Copy signing secret"
            >
              {copied ? <Check className="size-4" /> : <Copy className="size-4" />}
            </Button>
          </div>
        </div>

        <DialogClose asChild>
          <button
            type="button"
            className="text-sm text-muted-foreground hover:text-foreground mt-6 mx-auto block"
          >
            Done
          </button>
        </DialogClose>
      </DialogContent>
    </Dialog>
  );
}
