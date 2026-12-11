// License: Functional Source License, Version 1.1, Change Date: 2028-04-01, Change License: Apache-2.0
// Copyright (c) 2026 Sphyr

/**
 * Decodes a percent-encoded URI component.
 * Returns null if the string is malformed (URIError) rather than throwing.
 * Use in place of raw decodeURIComponent at trust boundaries (path params, query strings).
 */
export function safeDecodeURIComponent(value: string): string | null {
  try {
    return decodeURIComponent(value);
  } catch {
    return null;
  }
}
