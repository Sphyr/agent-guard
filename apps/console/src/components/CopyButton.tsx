import { useState } from 'react';
import { toast } from 'sonner';
import { Copy, Check } from 'lucide-react';
import { Button } from '@/components/ui/button';

interface CopyButtonProps {
  text: string;
  'aria-label'?: string;
}

export function CopyButton({ text, 'aria-label': ariaLabel = 'Copy rationale' }: Readonly<CopyButtonProps>) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      toast.error('Clipboard unavailable — please copy manually.');
    }
  };

  return (
    <Button variant="ghost" size="icon" onClick={() => void handleCopy()} aria-label={ariaLabel}>
      {copied ? <Check className="size-4" /> : <Copy className="size-4" />}
    </Button>
  );
}
