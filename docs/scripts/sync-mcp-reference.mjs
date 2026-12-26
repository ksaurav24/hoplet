#!/usr/bin/env node
// Synchronizes docs/content/docs/mcp/tools-reference.mdx with crates/hoplet-mcp/src/{tools,resources,prompts}.rs.
// Usage:
//   node scripts/sync-mcp-reference.mjs          # write synchronized MDX
//   node scripts/sync-mcp-reference.mjs --check  # exit 1 if MDX has drifted

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseRustMcpCatalog, renderMcpToolsReference } from './mcp-registry.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const docsRoot = path.resolve(__dirname, '..');
const repoRoot = path.resolve(docsRoot, '..');
const targetPath = path.join(docsRoot, 'content', 'docs', 'mcp', 'tools-reference.mdx');

const checkOnly = process.argv.includes('--check');
const catalog = parseRustMcpCatalog(repoRoot);
const { tools } = catalog;
const expected = renderMcpToolsReference(catalog);

if (checkOnly) {
  const current = fs.existsSync(targetPath) ? fs.readFileSync(targetPath, 'utf8') : '';
  if (current !== expected) {
    console.error(
      `MCP tools, tasks, resources or prompts reference drift detected in ${path.relative(repoRoot, targetPath)}.\n` +
        'Run `node docs/scripts/sync-mcp-reference.mjs` to regenerate from crates/hoplet-mcp/src/{tools,resources,prompts}.rs.',
    );
    process.exit(1);
  }
  console.log(`✓ ${path.relative(repoRoot, targetPath)} is in sync with all ${tools.length} Rust MCP tools.`);
} else {
  fs.writeFileSync(targetPath, expected, 'utf8');
  console.log(`Wrote ${path.relative(repoRoot, targetPath)} (${tools.length} MCP tools).`);
}
