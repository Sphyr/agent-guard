import { Label } from '@/components/ui/label';

export type DestinationAllowlistMode = 'ENFORCE' | 'MONITOR';

export interface DestinationAllowlistValue {
  /** false = no allowlist (the key can reach any public host). */
  enabled: boolean;
  /** Raw textarea content, one hostname per line. */
  text: string;
  mode: DestinationAllowlistMode;
}

/** Textarea content → entries sent to the API: trimmed, blank lines dropped. */
export function allowlistEntriesFromText(text: string): string[] {
  return text
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

/** Stable comparison key for dirty tracking (order and blank lines are not changes worth saving twice). */
export function allowlistValueKey(value: DestinationAllowlistValue): string {
  return value.enabled ? `on|${value.mode}|${allowlistEntriesFromText(value.text).join('\n')}` : 'off';
}

interface DestinationAllowlistFieldProps {
  value: DestinationAllowlistValue;
  onChange: (next: DestinationAllowlistValue) => void;
  /** The drawer's shared switch control. */
  renderToggle: (props: { id: string; checked: boolean; onChange: (next: boolean) => void }) => React.ReactNode;
}

function DestinationAllowlistField({ value, onChange, renderToggle }: Readonly<DestinationAllowlistFieldProps>) {
  const entryCount = allowlistEntriesFromText(value.text).length;

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between">
        <Label htmlFor="destination-allowlist-toggle">Restrict destinations</Label>
        {renderToggle({
          id: 'destination-allowlist-toggle',
          checked: value.enabled,
          onChange: (next) => onChange({ ...value, enabled: next }),
        })}
      </div>
      <p className="text-xs text-muted-foreground">
        {value.enabled
          ? 'This key can only reach the hosts listed below.'
          : 'Off: this key can reach any public host.'}
      </p>

      {value.enabled && (
        <>
          <Label htmlFor="destination-allowlist-hosts" className="sr-only">
            Allowed hosts
          </Label>
          <textarea
            id="destination-allowlist-hosts"
            value={value.text}
            onChange={(e) => onChange({ ...value, text: e.target.value })}
            rows={4}
            spellCheck={false}
            autoCapitalize="off"
            autoCorrect="off"
            placeholder={'api.openai.com\n*.example.com'}
            className="w-full font-mono text-xs border border-border rounded-md px-2 py-1.5 bg-background focus:outline-none focus:ring-2 focus:ring-ring"
          />
          <p className="text-xs text-muted-foreground">
            One hostname per line. <span className="font-mono">*.example.com</span> covers subdomains but not{' '}
            <span className="font-mono">example.com</span> itself.
          </p>

          {entryCount === 0 && (
            <div role="alert" className="p-2 bg-amber-50 border border-amber-200 text-amber-900 text-xs rounded">
              {value.mode === 'ENFORCE'
                ? 'No hosts listed. Every request from this key will be blocked.'
                : 'No hosts listed. Every request from this key will be recorded as off-list.'}
            </div>
          )}

          <div className="space-y-1">
            <Label htmlFor="destination-allowlist-mode">When a host is not listed</Label>
            <select
              id="destination-allowlist-mode"
              value={value.mode}
              onChange={(e) => onChange({ ...value, mode: e.target.value as DestinationAllowlistMode })}
              className="mt-1 w-full text-sm border border-border rounded-md px-2 py-1.5 bg-background focus:outline-none focus:ring-2 focus:ring-ring"
            >
              <option value="ENFORCE">Block the request</option>
              <option value="MONITOR">Allow and record it</option>
            </select>
          </div>
        </>
      )}
    </div>
  );
}

export default DestinationAllowlistField;
