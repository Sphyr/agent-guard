import { defineConfig } from 'tsup';

export default defineConfig({
  entry: ['errors.ts'],
  format: ['esm', 'cjs'],
  dts: true,
  outDir: 'dist',
  clean: true,
});
