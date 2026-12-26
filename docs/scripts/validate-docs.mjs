#!/usr/bin/env node
// Validates Hoplet documentation completeness, Rust MCP registry synchronization,
// search index sanitization, and link/anchor integrity against the static export.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  parseRustMcpCatalog,
  renderMcpToolsReference,
} from './mcp-registry.mjs';

import { parseRustApi, renderApiReference } from './api-registry.mjs';
import { loadSections } from './agent-docs.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const docsRoot = path.resolve(__dirname, '..');
const repoRoot = path.resolve(docsRoot, '..');
const contentRoot = path.join(docsRoot, 'content', 'docs');
const outRoot = path.join(docsRoot, 'out');
const sourceOnly = process.argv.includes('--source-only');

function walk(dir, ext) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walk(full, ext));
    } else if (!ext || full.endsWith(ext)) {
      results.push(full);
    }
  }
  return results;
}


const mdxFiles = walk(contentRoot, '.mdx');
console.log(`Checking ${mdxFiles.length} MDX documentation pages...`);

const allMdxText = mdxFiles
  .map((f) => fs.readFileSync(f, 'utf8'))
  .join('\n');

// 1. Verify MCP documentation is strictly synchronized with crates/hoplet-mcp/src/tools.rs
const mcpCatalog = parseRustMcpCatalog(repoRoot);
const { tools } = mcpCatalog;
const toolNames = tools.map((t) => t.name);

const toolsRefPath = path.join(contentRoot, 'mcp', 'tools-reference.mdx');
const toolsRefActual = fs.readFileSync(toolsRefPath, 'utf8');
const toolsRefExpected = renderMcpToolsReference(mcpCatalog);
if (toolsRefActual !== toolsRefExpected) {
  throw new Error(
    `MCP tools reference drift detected in ${path.relative(repoRoot, toolsRefPath)}.\n` +
      'Run `node docs/scripts/sync-mcp-reference.mjs` to regenerate from crates/hoplet-mcp/src/{tools,resources,prompts}.rs.',
  );
}

// Verify docs pages do not carry stale hardcoded MCP tool counts (excluding historical changelog entries)
const countCheckFiles = [
  ...walk(path.join(contentRoot, 'mcp'), '.mdx'),
  path.join(contentRoot, 'index.mdx'),
];
const countPattern = /\b(\d+)[-\s]+(?:schema-validated\s+)?(?:(?:Hoplet\s+)?MCP\s+)?tools?\b/gi;
for (const file of countCheckFiles) {
  const text = fs.readFileSync(file, 'utf8');
  for (const match of text.matchAll(countPattern)) {
    const found = Number.parseInt(match[1], 10);
    if (found !== tools.length) {
      throw new Error(
        `Stale MCP tool count "${match[0]}" in ${path.relative(repoRoot, file)} (expected ${tools.length}).`,
      );
    }
  }
}

const missingTools = toolNames.filter((t) => !allMdxText.includes(t));
if (missingTools.length > 0) {
  throw new Error(`Undocumented MCP tools: ${missingTools.join(', ')}`);
}
console.log(
  `✓ All ${tools.length} MCP tools, schemas, counts, and annotations are in sync with crates/hoplet-mcp/src/tools.rs.`,
);

// 2. Verify the endpoint reference matches the Rust route handlers
const endpoints = parseRustApi(repoRoot);
const endpointsPath = path.join(contentRoot, 'api', 'endpoints.mdx');
if (fs.readFileSync(endpointsPath, 'utf8') !== renderApiReference(endpoints)) {
  throw new Error(
    `API endpoint drift detected in ${path.relative(repoRoot, endpointsPath)}.\n` +
      'Run `node docs/scripts/sync-api-reference.mjs` to regenerate it from crates/hoplet-server/src/routes.',
  );
}
console.log(`✓ All ${endpoints.length} API endpoints and roles are in sync with crates/hoplet-server/src/routes.`);

// 3. Verify every top-level CLI subcommand is documented
const commandEnum = fs
  .readFileSync(path.join(repoRoot, 'crates/hoplet-cli/src/commands/mod.rs'), 'utf8')
  .match(/pub enum Command \{([\s\S]*?)\n\}/)[1];
const expectedCliCommands = [...commandEnum.matchAll(/^ {4}([A-Z]\w*)\b/gm)].map(
  (m) => `hoplet ${m[1].replace(/([a-z])([A-Z])/g, '$1-$2').toLowerCase()}`,
);
if (expectedCliCommands.length < 40) {
  throw new Error(`Only found ${expectedCliCommands.length} CLI commands. Has the Command enum moved?`);
}
const missingCli = expectedCliCommands.filter((c) => !allMdxText.includes(c));
if (missingCli.length > 0) {
  throw new Error(`Undocumented CLI commands: ${missingCli.join(', ')}`);
}
console.log(`✓ All ${expectedCliCommands.length} CLI commands are documented.`);

// 4. Verify the catalog page lists every template
const catalog = JSON.parse(fs.readFileSync(path.join(repoRoot, 'packages/ui/src/lib/catalog.json'), 'utf8'));
const catalogPage = fs.readFileSync(path.join(contentRoot, 'platform', 'catalog.mdx'), 'utf8');
const missingTemplates = catalog.filter((t) => !catalogPage.includes(`| \`${t.id}\` |`)).map((t) => t.id);
if (missingTemplates.length > 0 || !catalogPage.includes(`one of ${catalog.length} ready-made apps`)) {
  throw new Error(`Catalog page is out of date. Expected ${catalog.length} apps, missing: ${missingTemplates.join(', ') || 'none'}`);
}

// 5. Verify the Markdown copies for agents contain no MDX components
for (const page of loadSections().flatMap((section) => section.pages)) {
  const prose = page.markdown.replace(/```[\s\S]*?```/g, '').replace(/`[^`\n]*`/g, '');
  const tag = prose.match(/<\/?[A-Z][A-Za-z]*/);
  if (tag) throw new Error(`Markdown copy of ${page.route} still contains ${tag[0]}. Teach scripts/agent-docs.mjs about it.`);
}
console.log(`✓ Catalog (${catalog.length} apps) and Markdown copies are clean.`);

// 5b. Verify docs/lib/mcp-install.ts is byte-identical to packages/ui/src/lib/mcp-install.ts
const uiMcpInstallPath = path.join(repoRoot, 'packages', 'ui', 'src', 'lib', 'mcp-install.ts');
const docsMcpInstallPath = path.join(docsRoot, 'lib', 'mcp-install.ts');
if (!fs.existsSync(uiMcpInstallPath)) {
  throw new Error(`Missing ${path.relative(repoRoot, uiMcpInstallPath)}.`);
}
if (!fs.existsSync(docsMcpInstallPath)) {
  throw new Error(`Missing ${path.relative(repoRoot, docsMcpInstallPath)}.`);
}
if (!fs.readFileSync(uiMcpInstallPath).equals(fs.readFileSync(docsMcpInstallPath))) {
  throw new Error(
    'docs/lib/mcp-install.ts is not byte-identical to packages/ui/src/lib/mcp-install.ts. ' +
      'Copy packages/ui/src/lib/mcp-install.ts to docs/lib/mcp-install.ts.',
  );
}
console.log('✓ docs/lib/mcp-install.ts matches packages/ui/src/lib/mcp-install.ts byte-for-byte.');

// 5c. Verify every release asset name in docs/lib/downloads.ts appears in .github/workflows/release.yml or a script it calls
const downloadsPath = path.join(docsRoot, 'lib', 'downloads.ts');
if (!fs.existsSync(downloadsPath)) {
  throw new Error(
    `Missing ${path.relative(repoRoot, downloadsPath)}; cannot verify release asset names.`,
  );
}
const releaseWorkflowPath = path.join(repoRoot, '.github', 'workflows', 'release.yml');
if (!fs.existsSync(releaseWorkflowPath)) {
  throw new Error(
    `Missing ${path.relative(repoRoot, releaseWorkflowPath)}; cannot verify release asset names from docs/lib/downloads.ts.`,
  );
}
const releaseWorkflowText = fs.readFileSync(releaseWorkflowPath, 'utf8');
const calledScriptRefs = new Set(
  [...releaseWorkflowText.matchAll(/\b((?:scripts|packaging)\/[A-Za-z0-9._/-]+\.(?:sh|ps1|mjs|js|py))\b/g)].map(
    (m) => m[1],
  ),
);
let releaseCorpus = releaseWorkflowText;
for (const relScript of calledScriptRefs) {
  const absScript = path.join(repoRoot, relScript);
  if (fs.existsSync(absScript)) {
    releaseCorpus += `\n${fs.readFileSync(absScript, 'utf8')}`;
  }
}
const downloadsText = fs.readFileSync(downloadsPath, 'utf8');
const declaredAssets = new Set();
const shaConst = downloadsText.match(/SHA256SUMS_ASSET\s*=\s*['"]([^'"]+)['"]/);
if (shaConst) declaredAssets.add(shaConst[1]);
for (const m of downloadsText.matchAll(/\bname:\s*['"](hoplet-[^'"]+)['"]/g)) {
  declaredAssets.add(m[1]);
}
for (const m of downloadsText.matchAll(/`hoplet-\$\{[^}]+\}-((?:x86_64|aarch64)-linux\.tar\.gz)`/g)) {
  declaredAssets.add(m[1]);
}
if (declaredAssets.size === 0) {
  throw new Error(`No release asset names found in ${path.relative(repoRoot, downloadsPath)}.`);
}
const missingAssets = [...declaredAssets].filter((asset) => !releaseCorpus.includes(asset));
if (missingAssets.length > 0) {
  throw new Error(
    `Release asset name(s) from docs/lib/downloads.ts not found in .github/workflows/release.yml or scripts it calls: ${missingAssets.join(', ')}`,
  );
}
console.log(
  `✓ All ${declaredAssets.size} release asset names from docs/lib/downloads.ts appear in .github/workflows/release.yml (or scripts it calls).`,
);

// 5d. Verify skills/hoplet/ hub-and-spoke skill pack stays in sync with MCP tools, CLI commands/flags, and schemas
const skillsRoot = path.join(repoRoot, 'skills', 'hoplet');
const entrySkillPath = path.join(skillsRoot, 'SKILL.md');
if (!fs.existsSync(entrySkillPath)) {
  throw new Error(`Missing ${path.relative(repoRoot, entrySkillPath)}.`);
}
const entrySkillText = fs.readFileSync(entrySkillPath, 'utf8');
const fmMatch = entrySkillText.match(/^---\n([\s\S]*?)\n---\n([\s\S]*)$/);
if (!fmMatch) {
  throw new Error('skills/hoplet/SKILL.md is missing YAML frontmatter.');
}
const fmName = fmMatch[1].match(/^name:\s*(.+)$/m)?.[1]?.trim();
const fmDesc = fmMatch[1].match(/^description:\s*(.+)$/m)?.[1]?.trim();
if (fmName !== 'hoplet' || !fmDesc) {
  throw new Error('skills/hoplet/SKILL.md frontmatter must set `name: hoplet` and a non-empty `description`.');
}
const approxTokens = Math.ceil(entrySkillText.trim().split(/\s+/).length * 1.35);
if (approxTokens > 650) {
  throw new Error(
    `skills/hoplet/SKILL.md is too large (~${approxTokens} estimated tokens; keep <= 650 and move details into subskills/).`,
  );
}

const requiredSubskills = [
  'setup-and-connect.md',
  'deploy-and-config.md',
  'databases-and-backups.md',
  'debug-and-operate.md',
];
for (const sub of requiredSubskills) {
  const subPath = path.join(skillsRoot, 'subskills', sub);
  if (!fs.existsSync(subPath)) {
    throw new Error(`Missing required sub-skill ${path.relative(repoRoot, subPath)}.`);
  }
  if (!entrySkillText.includes(`subskills/${sub}`)) {
    throw new Error(`skills/hoplet/SKILL.md does not route to subskills/${sub}.`);
  }
}

const skillFiles = walk(skillsRoot, '.md');
const toolNameSet = new Set(toolNames);

// Generated and compared with the live Clap tree by hoplet-cli/tests/skill_commands.rs.
const cliTree = JSON.parse(fs.readFileSync(path.join(docsRoot, 'scripts/skill-commands.json'), 'utf8'));
const groups = new Set(Object.keys(cliTree).filter(k => k.includes(' ')).map(k => k.slice(0,k.lastIndexOf(' '))));
const toolRefPattern = /`([a-z]+_[a-z0-9_]+)`/g;
const nonTools = new Set(['backup_failed','build_type','build_where','compose_path','compose_service','pending_approval','plan_id']);
const schemaRefPattern =
  /(?:https:\/\/raw\.githubusercontent\.com\/hoplet-org\/hoplet\/main\/)?(docs\/public\/schema\/[A-Za-z0-9._-]+)/g;
const relMdLinkPattern = /\]\((?!https?:\/\/|\/|#)([^)\s#]+\.md)(?:#[^)\s]*)?\)/g;

const promptNames = new Set(mcpCatalog.prompts.map(p => p.name));
const resourcePatterns = [
  ...mcpCatalog.resources.map(r => r.uri),
  ...mcpCatalog.resourceTemplates.map(r => r.uriTemplate),
].map(uri => new RegExp('^' + uri.replace('{?tail}', '(?:\\?tail=[1-9][0-9]{0,2}|\\?tail=1000)?')
  .replace(/\{[a-z_]+\}/g, '[^/?#]+') + '$'));
const skillErrors = [];
for (const file of skillFiles) {
  const rel = path.relative(repoRoot, file);
  const text = fs.readFileSync(file, 'utf8');

  for (const [, uri] of text.matchAll(/`(hoplet:\/\/[^`]+)`/g)) {
    if (!resourcePatterns.some(pattern => pattern.test(uri))) skillErrors.push(`${rel}: unknown resource ${uri}`);
  }
  for (const [, name] of text.matchAll(/(?:prompt\s+`([a-z0-9-]+)`)/gi)) {
    if (!promptNames.has(name)) skillErrors.push(`${rel}: unknown prompt ${name}`);
  }

  // Relative markdown links inside skills/hoplet/
  for (const m of text.matchAll(relMdLinkPattern)) {
    const resolved = path.resolve(path.dirname(file), m[1]);
    if (!fs.existsSync(resolved)) {
      skillErrors.push(`${rel}: broken relative link "${m[1]}"`);
    }
  }

  // Schema paths & raw GitHub schema URLs
  for (const m of text.matchAll(schemaRefPattern)) {
    const schemaFile = path.join(repoRoot, m[1]);
    if (!fs.existsSync(schemaFile)) {
      skillErrors.push(`${rel}: missing schema file "${m[1]}"`);
    }
  }

  // MCP tool names
  for (const m of text.matchAll(toolRefPattern)) {
    if (!nonTools.has(m[1]) && !toolNameSet.has(m[1])) {
      skillErrors.push(`${rel}: unknown MCP tool "${m[1]}"`);
    }
  }

  // CLI subcommands & flags on `hoplet <cmd> ...` invocations
  const lines = text.split('\n');
  let logicalLines = [];
  for (let i = 0; i < lines.length; i++) {
    let line = lines[i].trim();
    while (line.endsWith('\\') && i + 1 < lines.length) {
      line = `${line.slice(0, -1).trim()} ${lines[++i].trim()}`;
    }
    logicalLines.push(line);
  }
  const candidates = [...logicalLines];
  for (const m of text.matchAll(/`(hoplet\s+[^`]+)`/g)) {
    candidates.push(m[1]);
  }
  for (const raw of candidates) {
    // Strip leading shell pipes / prompts / comments
    if (raw.startsWith('#')) continue;
    const hopletMatch = raw.match(/(?:^|[|;&]\s*|\$\(\s*)hoplet\s+([a-z][a-z0-9-]*)(.*)/);
    if (!hopletMatch) continue;
    const sub = hopletMatch[1];
    const rest = hopletMatch[2];
    let command = sub;
    const words = rest.split(/\s*(?:\||&&|;|\)|#)/)[0].trim().split(/\s+/);
    const flags = new Set(cliTree['']);
    const used = [];
    for (let i = 0; i < words.length; i++) {
      const word = words[i];
      if (word.startsWith('-')) {
        used.push(word.split('=')[0]);
        if (['--node', '--context', '--server', '--output', '-o'].includes(word)) i++;
      } else if (groups.has(command) && /^[a-z][a-z0-9-]*$/.test(word)) {
        for (const flag of cliTree[command]) flags.add(flag);
        command += ' ' + word;
      }
    }
    if (!Object.hasOwn(cliTree, command)) {
      skillErrors.push(`${rel}: unknown CLI command "hoplet ${command}"`);
      continue;
    }
    for (const flag of cliTree[command]) flags.add(flag);
    for (const flag of used) {
      if (!flags.has(flag)) skillErrors.push(`${rel}: unknown CLI flag "${flag}" on "hoplet ${command}"`);
    }
  }
}

if (skillErrors.length > 0) {
  throw new Error(`Agent skill drift detected in skills/hoplet/:\n${[...new Set(skillErrors)].join('\n')}`);
}
console.log(
  `✓ skills/hoplet/ (${skillFiles.length} files, SKILL.md ~${approxTokens} est. tokens) matches MCP tools, CLI commands/flags, and schemas.`,
);

if (sourceOnly) {
  console.log('✓ Source-only validation checks passed.');
  process.exit(0);
}

// 6. Verify all internal /docs/... links and #anchors resolve in the built static export
if (!fs.existsSync(outRoot)) {
  throw new Error(`Static export directory ${outRoot} does not exist. Run pnpm build first.`);
}

const linkPattern = /(?:[hH]ref(?:=|: )["']|\]\()(\/docs\/[^"')\s]*)/g;
const errors = [];
let checkedLinks = 0;

const siteFiles = ['app', 'components', 'lib'].flatMap((dir) => walk(path.join(docsRoot, dir), '.tsx').concat(walk(path.join(docsRoot, dir), '.ts')));

for (const file of [...mdxFiles, ...siteFiles]) {
  const text = fs.readFileSync(file, 'utf8');
  for (const match of text.matchAll(linkPattern)) {
    const rawHref = match[1];
    const [routePart, hashPart] = rawHref.split('#');
    const cleanRoute = routePart.endsWith('/') ? routePart : `${routePart}/`;
    const htmlFile = path.join(outRoot, cleanRoute, 'index.html');
    checkedLinks++;

    if (!fs.existsSync(htmlFile)) {
      errors.push(
        `${path.relative(docsRoot, file)}: broken route link "${rawHref}" (missing ${path.relative(docsRoot, htmlFile)})`,
      );
      continue;
    }

    if (hashPart) {
      const html = fs.readFileSync(htmlFile, 'utf8');
      if (!html.includes(`id="${hashPart}"`)) {
        errors.push(`${path.relative(docsRoot, file)}: broken anchor "#${hashPart}" in "${rawHref}"`);
      }
    }
  }
}

if (errors.length > 0) {
  console.error('Link validation errors:\n' + errors.join('\n'));
  process.exit(1);
}

console.log(`✓ All ${checkedLinks} internal /docs/... links and anchors resolved cleanly in out/.`);

// 7. Verify exported static search index contains no leaked MDX JSX tags/attributes
const searchExportPath = path.join(outRoot, 'api', 'search');
if (!fs.existsSync(searchExportPath)) {
  throw new Error(`Static search export ${searchExportPath} does not exist.`);
}

const searchExport = JSON.parse(fs.readFileSync(searchExportPath, 'utf8'));
const indexedDocs = Object.values(searchExport?.docs?.docs ?? {});
if (indexedDocs.length === 0) {
  throw new Error('Static search export contains no indexed documents.');
}

const jsxLeakPattern =
  /<(?:Card|File|Cards|Files|Callout|RoleBadge)\b|<[A-Z][A-Za-z0-9]*\s+[a-zA-Z_-]+=|\b(?:href|title|description)=["']/;
const leaks = [];
for (const doc of indexedDocs) {
  if (typeof doc?.content !== 'string') continue;
  if (jsxLeakPattern.test(doc.content)) {
    leaks.push(`${doc.id ?? doc.url}: ${doc.content.slice(0, 140)}`);
  }
}

const emptyRolePattern = /\(\s*,|\bRoleBadge\b/;
for (const doc of indexedDocs) {
  if (typeof doc?.content !== 'string') continue;
  if (emptyRolePattern.test(doc.content)) {
    leaks.push(`${doc.id ?? doc.url}: empty role/JSX artifact in "${doc.content.slice(0, 140)}"`);
  }
}

if (leaks.length > 0) {
  throw new Error(
    `MDX JSX leakage found in exported search index (${leaks.length} entries):\n` +
      leaks.slice(0, 10).join('\n'),
  );
}

const mcpGuideDoc = indexedDocs.find(
  (doc) =>
    doc?.url === '/docs/mcp#section-guide' &&
    typeof doc?.content === 'string' &&
    doc.content.includes('MCP tools') &&
    doc.content.includes('Every tool, its arguments'),
);
if (!mcpGuideDoc) {
  throw new Error(
    'Expected human-readable card title and description for /docs/mcp#section-guide in exported search index.',
  );
}

console.log(
  `✓ Exported search index (${indexedDocs.length} documents) contains no JSX leakage and preserves card titles/descriptions.`,
);
