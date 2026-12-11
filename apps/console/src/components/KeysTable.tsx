import { useState } from 'react';
import { Table, TableHeader, TableBody, TableRow, TableHead } from '@/components/ui/table';
import { Skeleton } from '@/components/ui/skeleton';
import { Button } from '@/components/ui/button';
import KeyRow from './KeyRow';
import type { ConsoleKey } from '@/lib/api';

interface KeysTableProps {
  keys: ConsoleKey[] | null;
  error: string | null;
  isLoading: boolean;
  onRevoke: (keyId: string, name: string) => void;
  onCreate: () => void;
}

export function KeysTable({ keys, error, isLoading, onRevoke, onCreate }: Readonly<KeysTableProps>) {
  const [expandedId, setExpandedId] = useState<string | null>(null);

  if (isLoading) {
    return (
      <div aria-busy="true" className="space-y-2">
        <Skeleton className="h-12 w-full" />
        <Skeleton className="h-12 w-full" />
        <Skeleton className="h-12 w-full" />
      </div>
    );
  }

  if (error) {
    return <div className="text-destructive text-sm">Failed to load keys — try refreshing.</div>;
  }

  const activeKeys = keys?.filter((k) => k.revoked_at === null) ?? [];
  const revokedKeys = keys?.filter((k) => k.revoked_at !== null) ?? [];
  const allKeys = [...activeKeys, ...revokedKeys];

  if (allKeys.length === 0) {
    return (
      <div className="text-center py-12">
        <h3 className="text-lg font-semibold">No API keys yet</h3>
        <p className="text-sm text-muted-foreground mt-1">
          Create your first key to start sending requests through Agent Guard.
        </p>
        <Button className="mt-4" onClick={onCreate}>
          + Create Key
        </Button>
      </div>
    );
  }

  if (activeKeys.length === 0 && revokedKeys.length > 0) {
    return (
      <div className="space-y-4">
        <div className="text-center py-8">
          <h3 className="text-lg font-semibold">All keys revoked</h3>
          <p className="text-sm text-muted-foreground mt-1">Create a new key to resume sending requests.</p>
          <Button className="mt-4" onClick={onCreate}>
            + Create Key
          </Button>
        </div>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Name</TableHead>
              <TableHead className="text-right">Requests</TableHead>
              <TableHead>Last Used</TableHead>
              <TableHead className="text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {revokedKeys.map((row) => (
              <KeyRow key={row.key_id} row={row} expanded={false} onExpand={() => {}} onRevoke={onRevoke} />
            ))}
          </TableBody>
        </Table>
      </div>
    );
  }

  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Name</TableHead>
          <TableHead className="text-right">Requests</TableHead>
          <TableHead>Last Used</TableHead>
          <TableHead className="text-right">Actions</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {allKeys.map((row) => (
          <KeyRow
            key={row.key_id}
            row={row}
            expanded={expandedId === row.key_id}
            onExpand={() => setExpandedId((prev) => (prev === row.key_id ? null : row.key_id))}
            onRevoke={onRevoke}
          />
        ))}
      </TableBody>
    </Table>
  );
}
