import type { remediationSchema, requestSchema, responseSchema } from '../contract/schema';

// Use ReturnType<typeof schema.parse> instead of z.infer<> to avoid cross-version
// type mismatch: sdk/contract/schema.ts uses zod v3 while sdk/ts/node_modules has
// zod v4 — z.infer<v3Schema> with a v4 z produces `unknown`.
export type SphyrRequest = ReturnType<typeof requestSchema.parse>;
export type SphyrResponse = ReturnType<typeof responseSchema.parse>;
export type SphyrRemediation = ReturnType<typeof remediationSchema.parse>;
