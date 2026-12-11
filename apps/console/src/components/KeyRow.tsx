import { useState, useEffect } from 'react';
import { Link } from 'react-router';
import { TableRow, TableCell } from '@/components/ui/table';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip as RechartsTooltip, ResponsiveContainer } from 'recharts';
import { cn, timeAgo } from '@/lib/utils';
import { consoleApi, type ConsoleKey, type ChartDay } from '@/lib/api';

interface KeyRowProps {
  row: ConsoleKey;
  expanded: boolean;
  onExpand: () => void;
  onRevoke: (keyId: string, name: string) => void;
}

export default function KeyRow({ row, expanded, onExpand, onRevoke }: Readonly<KeyRowProps>) {
  const [chartData, setChartData] = useState<ChartDay[] | null>(null);
  const isRevoked = row.revoked_at !== null;

  useEffect(() => {
    if (!expanded || chartData || isRevoked) return;
    const controller = new AbortController();
    consoleApi
      .getKeyChart(row.key_id, { signal: controller.signal })
      .then((res) => setChartData(res.days))
      .catch((err: unknown) => {
        if (err instanceof Error && err.name === 'AbortError') return;
        setChartData([]);
      });
    return () => controller.abort();
  }, [expanded, chartData, row.key_id, isRevoked]);

  const handleRevokeClick = (e: React.MouseEvent) => {
    e.stopPropagation();
    onRevoke(row.key_id, row.name);
  };

  return (
    <>
      <TableRow
        data-testid={`key-row-${row.key_id}`}
        className={cn('cursor-pointer hover:bg-muted/50', isRevoked && 'opacity-50')}
        onClick={() => !isRevoked && onExpand()}
      >
        <TableCell className="font-mono text-sm">{row.name}</TableCell>
        <TableCell className="text-right text-sm tabular-nums">{row.requests.toLocaleString()}</TableCell>
        <TableCell className="text-sm text-muted-foreground">{timeAgo(row.last_used)}</TableCell>
        <TableCell className="text-right">
          {isRevoked ? (
            <Badge variant="secondary">Revoked</Badge>
          ) : (
            <div className="flex items-center justify-end gap-1">
              <span className="text-xs text-muted-foreground mr-2">Key shown once at creation</span>
              <Button
                size="sm"
                variant="ghost"
                className="text-destructive"
                data-testid={`revoke-key-${row.key_id}`}
                onClick={handleRevokeClick}
              >
                Revoke
              </Button>
            </div>
          )}
        </TableCell>
      </TableRow>
      {expanded && !isRevoked && (
        <TableRow>
          <TableCell colSpan={4} className="bg-muted/40 p-4">
            <div className="h-[120px]">
              {chartData ? (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chartData}>
                    <CartesianGrid strokeDasharray="3 3" className="stroke-border" />
                    <XAxis dataKey="day" tick={{ fontSize: 11 }} />
                    <YAxis tick={{ fontSize: 11 }} />
                    <RechartsTooltip />
                    <Bar dataKey="requests" fill="hsl(var(--primary))" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              ) : (
                <div className="flex items-center justify-center h-full text-sm text-muted-foreground">
                  Loading chart...
                </div>
              )}
            </div>
            <div className="mt-2">
              <Link
                to={`/trace?key=${encodeURIComponent(row.key_id)}`}
                className="text-sm text-muted-foreground hover:text-foreground"
                data-testid={`trace-link-${row.key_id}`}
              >
                Trace →
              </Link>
            </div>
          </TableCell>
        </TableRow>
      )}
    </>
  );
}
