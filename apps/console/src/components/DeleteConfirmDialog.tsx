// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// Reusable destructive-confirmation dialog Destructive Actions.
// Branches on subject ('destination' | 'rule') and whether dependent rules exist.

import { useState } from 'react';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
  DialogFooter,
} from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { humanizeTrigger } from '@/lib/triggers';
import type { NotificationRule } from '@/lib/api';

interface DeleteConfirmDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  subject: 'destination' | 'rule';
  subjectLabel: string;
  dependentRules?: NotificationRule[];
  onConfirm: () => Promise<void>;
}

export default function DeleteConfirmDialog({
  open,
  onOpenChange,
  subject,
  subjectLabel,
  dependentRules,
  onConfirm,
}: Readonly<DeleteConfirmDialogProps>) {
  const [deleting, setDeleting] = useState(false);

  const handleConfirm = async () => {
    setDeleting(true);
    try {
      await onConfirm();
    } finally {
      setDeleting(false);
    }
  };

  // Derive dialog copy based on subject + dependentRules
  const hasDependents =
    subject === 'destination' && dependentRules !== undefined && dependentRules.length > 0;

  let title: string;
  let description: string;
  let ctaLabel: string;
  let dismissLabel: string;

  if (subject === 'rule') {
    title = 'Delete rule?';
    description = 'This rule will stop firing. This cannot be undone.';
    ctaLabel = 'Delete';
    dismissLabel = 'Keep rule';
  } else if (hasDependents) {
    const count = dependentRules!.length;
    const ruleNames = dependentRules!.map((r) => humanizeTrigger(r.trigger_type)).join(', ');
    title = 'Delete destination?';
    description = `Deleting this destination will also remove ${count} rule${count === 1 ? '' : 's'}: ${ruleNames}. This cannot be undone.`;
    ctaLabel = 'Delete destination and rules';
    dismissLabel = 'Keep destination';
  } else {
    title = 'Delete destination?';
    description = 'This will permanently remove the destination and stop all deliveries.';
    ctaLabel = 'Delete';
    dismissLabel = 'Keep destination';
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className="sm:max-w-lg"
        aria-label={`Confirm deleting ${subject} ${subjectLabel}`}
      >
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>

        <DialogFooter>
          <Button
            type="button"
            variant="ghost"
            onClick={() => onOpenChange(false)}
            disabled={deleting}
          >
            {dismissLabel}
          </Button>
          <Button
            type="button"
            variant="destructive"
            onClick={() => void handleConfirm()}
            disabled={deleting}
          >
            {deleting ? 'Deleting…' : ctaLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
