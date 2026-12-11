#!/usr/bin/env node
// Writes docs/openapi.json from lib/openapi.js: npm run openapi
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { openapi } from '../lib/openapi.js';

const out = fileURLToPath(new URL('../docs/openapi.json', import.meta.url));
fs.writeFileSync(out, `${JSON.stringify(openapi(), null, 2)}\n`);
console.log(`Wrote ${out}`);
