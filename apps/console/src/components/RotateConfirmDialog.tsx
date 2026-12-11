// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

// Pre-rotation warning dialog Destructive Actions row 4.
// Warns the user that their current secret stops working immediately on confirm.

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

interface RotateConfirmDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  destinationLabel: string;
  onConfirm: () => Promise<void>;
}

export default function RotateConfirmDialog({
  open,
  onOpenChange,
  destinationLabel,
  onConfirm,
}: Readonly<RotateConfirmDialogProps>) {
  const [rotating, setRotating] = useState(false);

  const handleConfirm = async () => {
    setRotating(true);
    try {
      await onConfirm();
    } finally {
      setRotating(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className="sm:max-w-lg"
        aria-label={`Confirm rotating signing secret for ${destinationLabel}`}
      >
        <DialogHeader>
          <DialogTitle>Rotate signing secret?</DialogTitle>
          <DialogDescription>
            Your current secret will stop working immediately. Update your receiver before rotating.
          </DialogDescription>
        </DialogHeader>

        <DialogFooter>
          <Button
            type="button"
            variant="ghost"
            onClick={() => onOpenChange(false)}
            disabled={rotating}
          >
            {"Don't rotate"}
          </Button>
          <Button
            type="button"
            variant="destructive"
            onClick={() => void handleConfirm()}
            disabled={rotating}
          >
            {rotating ? 'Rotating…' : 'Rotate'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
