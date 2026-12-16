// Generates dist/integrity-manifest.json with SHA-256 hashes of every built static asset
// to mitigate web code-delivery risk (A1). Zero external dependencies.

import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';

const distDir = resolve('dist');
const files = [];

function walk(dir) {
  for (const name of readdirSync(dir).sort()) {
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      walk(full);
    } else {
      const rel = relative(distDir, full).replace(/\\/g, '/');
      if (rel === 'integrity-manifest.json') continue;
      const buf = readFileSync(full);
      const sha256 = createHash('sha256').update(buf).digest('hex');
      files.push({ path: rel, bytes: buf.length, sha256 });
    }
  }
}

walk(distDir);

const manifest = {
  format: 'keychat-web-integrity-v1',
  generatedAt: new Date().toISOString(),
  fileCount: files.length,
  files,
};

const outPath = join(distDir, 'integrity-manifest.json');
writeFileSync(outPath, JSON.stringify(manifest, null, 2) + '\r\n', 'utf8');
console.log(`Generated ${outPath} (${files.length} files hashed)`);
for (const f of files) {
  console.log(`  ${f.sha256.slice(0, 16)}…  ${String(f.bytes).padStart(9)} B  ${f.path}`);
}
