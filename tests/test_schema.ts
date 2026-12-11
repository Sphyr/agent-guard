import { applySchema } from './helpers/db';
import { env } from 'cloudflare:test';

async function testSchema() {
  console.log('Applying schema...');
  try {
    await applySchema();
    console.log('Schema applied successfully.');
  } catch (err) {
    console.error('Schema application failed:', err);
  }
}

testSchema();
