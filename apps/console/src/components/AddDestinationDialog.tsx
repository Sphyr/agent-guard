// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// Add destination dialog — URL / Kind (webhook|slack) / Label form.
// Calls consoleApi.createWebhook on submit; on success passes the reveal-once secret to onCreated().
// Does NOT expose an events multiselect — legacy events fan-out is retired from customer-facing UI
// (REVIEWS Cursor HIGH 3); trigger subscriptions go through AddRuleDialog → /notifications/rules.

import { useState } from 'react';
import { toast } from 'sonner';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
  DialogFooter,
} from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { consoleApi } from '@/lib/api';

// Slack Incoming Webhook URL regex — matches server-side SLACK_URL_RE from plan 04.
const SLACK_URL_RE = /^https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+$/;

interface AddDestinationDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCreated: (secret: string) => void;
}

export default function AddDestinationDialog({
  open,
  onOpenChange,
  onCreated,
}: Readonly<AddDestinationDialogProps>) {
  const [url, setUrl] = useState('');
  const [kind, setKind] = useState<'webhook' | 'slack'>('webhook');
  const [label, setLabel] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errors, setErrors] = useState<Record<string, string>>({});

  const reset = () => {
    setUrl('');
    setKind('webhook');
    setLabel('');
    setSubmitting(false);
    setErrors({});
  };

  const handleOpenChange = (next: boolean) => {
    if (!next) reset();
    onOpenChange(next);
  };

  const validate = (): Record<string, string> => {
    const errs: Record<string, string> = {};
    if (!url || !url.startsWith('https://')) {
      errs.url = 'Destination URL must use HTTPS.';
    } else if (kind === 'slack' && !SLACK_URL_RE.test(url)) {
      errs.url =
        'Enter a valid Slack Incoming Webhook URL (format: hooks.slack.com/services/T.../B.../...).';
    }
    if (label.length > 60) {
      errs.label = 'Label must be 60 characters or fewer.';
    }
    return errs;
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const errs = validate();
    if (Object.keys(errs).length > 0) {
      setErrors(errs);
      return;
    }
    setSubmitting(true);
    setErrors({});
    try {
      // Pass all 5 legacy-fan-out events so the server validation passes.
      // Trigger-based routing goes through notification_rules, not this array.
      const legacyEvents = ['HONEYTOKEN', 'ENTROPY_BLOCKED', 'KEY_PAUSED', 'LOW_BALANCE', 'KEY_BUDGET_EXCEEDED'];
      const res = await consoleApi.createWebhook(url.trim(), legacyEvents, kind, label.trim() || undefined);
      reset();
      onCreated(res.secret);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      if (msg.toLowerCase().includes('not found') || msg.includes('404')) {
        setErrors({ form: 'Destination not found or you don\'t have access.' });
      } else {
        toast.error('Failed to save destination. Please try again.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  const selectClass =
    'w-full border border-input bg-background rounded-lg px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-ring';

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Add destination</DialogTitle>
          <DialogDescription>
            Slack channels or generic webhook URLs receive alerts when your rules fire.
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4 mt-2">
          {/* URL */}
          <div className="space-y-1">
            <Label htmlFor="dest-url" className="text-xs font-semibold text-muted-foreground">
              Destination URL
            </Label>
            <Input
              id="dest-url"
              type="url"
              placeholder="https://..."
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              disabled={submitting}
              aria-describedby={errors.url ? 'dest-url-error' : undefined}
            />
            {errors.url && (
              <p id="dest-url-error" className="text-sm text-destructive mt-1">
                {errors.url}
              </p>
            )}
          </div>

          {/* Kind */}
          <div className="space-y-1">
            <Label htmlFor="dest-kind" className="text-xs font-semibold text-muted-foreground">
              Type
            </Label>
            <select
              id="dest-kind"
              value={kind}
              onChange={(e) => setKind(e.target.value as 'webhook' | 'slack')}
              disabled={submitting}
              className={selectClass}
              aria-label="Destination type"
            >
              <option value="webhook">Webhook</option>
              <option value="slack">Slack</option>
            </select>
          </div>

          {/* Label */}
          <div className="space-y-1">
            <Label htmlFor="dest-label" className="text-xs font-semibold text-muted-foreground">
              Label <span className="font-normal">(optional)</span>
            </Label>
            <Input
              id="dest-label"
              type="text"
              placeholder="Friendly name (optional)"
              value={label}
              maxLength={60}
              onChange={(e) => setLabel(e.target.value)}
              disabled={submitting}
            />
            {errors.label && (
              <p className="text-sm text-destructive mt-1">{errors.label}</p>
            )}
          </div>

          {errors.form && (
            <p className="text-sm text-destructive">{errors.form}</p>
          )}

          <DialogFooter>
            <Button
              type="button"
              variant="ghost"
              onClick={() => handleOpenChange(false)}
              disabled={submitting}
            >
              Discard
            </Button>
            <Button type="submit" variant="default" disabled={submitting}>
              {submitting ? 'Saving…' : 'Save and test'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
