import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, test } from '@playwright/test';

const meta = (folder: string) =>
  JSON.parse(readFileSync(join('content/docs', folder, 'meta.json'), 'utf8')).pages as string[];
const ALL_DOC_ROUTES = meta('')
  .filter((page) => !/^(---|\[)/.test(page))
  .flatMap((page) => (page === 'cli' || page === 'api' ? meta(page).map((child) => `${page}/${child}`) : page))
  .map((page) => `/docs/${page}/`.replace(/\/index\/$/, '/'));

test('introduction renders without horizontal overflow and displays main sections', async ({
  page,
}, info) => {
  await page.goto('/docs/');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(
    'Hoplet documentation',
  );
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth > window.innerWidth,
  );
  expect(overflow).toBe(false);

  if (info.project.name === 'mobile') {
    await page
      .getByRole('button', { name: 'Open Sidebar', exact: true })
      .click();
  }

  for (const section of [
    'Get started',
    'Deploy',
    'Run',
    'Coding agents',
    'Look after the server',
    'Reference',
  ]) {
    await expect(page.getByText(section, { exact: true }).first()).toBeVisible();
  }
});

test('every documentation page resolves with status 200 and renders its title', async ({
  page,
  request,
}) => {
  expect(ALL_DOC_ROUTES.length).toBeGreaterThan(30);
  for (const route of ALL_DOC_ROUTES) {
    const response = await request.get(route);
    expect(response.status(), route).toBe(200);
  }

  await page.goto('/docs/cli/');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(
    'CLI reference',
  );

  await page.goto('/docs/mcp/tools-reference/');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(
    'MCP tools',
  );

  await page.goto('/docs/api/endpoints/');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(
    'API endpoints',
  );
});

test('built static search finds CLI, MCP, and platform topics without leaking MDX JSX markup', async ({
  page,
  request,
}) => {
  const searchResponse = await request.get('/api/search');
  expect(searchResponse.status()).toBe(200);
  const searchPayload = (await searchResponse.json()) as {
    docs?: { docs?: Record<string, { id?: string; url?: string; content?: string }> };
  };
  const indexedDocs = Object.values(searchPayload.docs?.docs ?? {});
  expect(indexedDocs.length).toBeGreaterThan(0);

  const jsxLeakPattern =
    /<(?:Card|File|Cards|Files|Callout|RoleBadge)\b|<[A-Z][A-Za-z0-9]*\s+[a-zA-Z_-]+=|\b(?:href|title|description)=["']/;
  for (const doc of indexedDocs) {
    if (typeof doc.content !== 'string') continue;
    expect(doc.content, `JSX leak in ${doc.id ?? doc.url}`).not.toMatch(
      jsxLeakPattern,
    );
  }

  expect(
    indexedDocs.some(
      (doc) =>
        doc.url === '/docs/mcp#section-guide' &&
        typeof doc.content === 'string' &&
        doc.content.includes('MCP tools') &&
        doc.content.includes('Every tool, its arguments'),
    ),
  ).toBe(true);

  await page.goto('/docs/');
  await page
    .getByRole('button', { name: /Search/ })
    .first()
    .click();
  const input = page.getByRole('combobox');
  await input.fill('mcp');
  const options = page.getByRole('option');
  await expect(options.first()).toBeVisible();
  const optionTexts = await options.allTextContents();
  for (const text of optionTexts) {
    expect(text).not.toMatch(jsxLeakPattern);
    expect(text).not.toMatch(/\(\s*,/);
  }
  expect(
    optionTexts.some((text) => text.includes('MCP tools')),
  ).toBe(true);

  await input.fill('rollback_app');
  await expect(
    page
      .getByRole('option')
      .filter({ hasText: 'MCP tools' })
      .first(),
  ).toBeVisible();
});

test('MCP tools page documents every tool in the Rust registry', async ({ page }) => {
  await page.goto('/docs/mcp/tools-reference/');
  // Resource and prompt tables come first, so pick the tool table by its column.
  const toolTable = page.locator('table').filter({
    has: page.getByRole('columnheader', { name: 'Effect' }),
  });
  await expect(toolTable.locator('tbody tr')).toHaveCount(53);

  for (const toolName of [
    'diagnose_app',
    'wake_app',
    'list_catalog',
    'list_previews',
    'create_preview',
    'delete_preview',
    'github_status',
    'list_github_repos',
    'list_github_branches',
  ]) {
    await expect(
      page.locator(`h3[id="${toolName}"]`),
      `missing heading anchor for ${toolName}`,
    ).toBeVisible();
  }
});

test('theme defaults to dark and toggles cleanly to light and back', async ({
  page,
}, info) => {
  await page.emulateMedia({ colorScheme: 'light', reducedMotion: 'reduce' });
  await page.goto('/docs/');
  await page.evaluate(() => localStorage.removeItem('theme'));
  await page.reload();
  await expect(page.locator('html')).toHaveClass(/dark/);

  if (info.project.name === 'mobile') {
    await page
      .getByRole('button', { name: 'Open Sidebar', exact: true })
      .click();
  }

  await page
    .getByRole('button', { name: 'Toggle color theme', exact: true })
    .first()
    .click();
  await expect(page.locator('html')).not.toHaveClass(/dark/);

  await page
    .getByRole('button', { name: 'Toggle color theme', exact: true })
    .first()
    .click();
  await expect(page.locator('html')).toHaveClass(/dark/);
});

test('agents can read every page as Markdown', async ({ page, request }) => {
  const index = await (await request.get('/llms.txt')).text();
  for (const route of ALL_DOC_ROUTES) {
    const url = `${route.replace(/\/$/, '')}.md`;
    expect(index, url).toContain(`(${url})`);
    const markdown = await request.get(url);
    expect(markdown.status(), url).toBe(200);
    expect(await markdown.text(), url).toMatch(/^# /);
  }
  expect((await request.get('/llms-full.txt')).status()).toBe(200);

  await page.goto('/docs/quickstart/');
  await expect(page.locator('link[type="text/markdown"]')).toHaveAttribute('href', /\/docs\/quickstart\.md$/);
});

test('copy page puts Markdown on the clipboard and reports failure', async ({ page }) => {
  await page.goto('/docs/quickstart/');
  await page.evaluate(() => {
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: async (text: string) => { document.body.dataset.copied = text; } },
    });
  });
  await page.getByRole('button', { name: 'Copy page' }).click();
  await expect(page.getByRole('button', { name: 'Copied' })).toBeVisible();
  await expect(page.locator('body')).toHaveAttribute('data-copied', /^# Quickstart/);
  await page.route('**/docs/quickstart.md', (route) => route.abort());
  await expect(page.getByRole('button', { name: 'Copy page' })).toBeVisible();
  await page.getByRole('button', { name: 'Copy page' }).click();
  await expect(page.getByRole('button', { name: /Copy failed/ })).toBeVisible();
});

test('moved pages send readers to the new address', async ({ page }) => {
  await page.goto('/docs/platform/');
  await expect(page).toHaveURL(/\/docs\/architecture\/$/);
});

test('documentation pages fit narrow screens', async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  for (const route of ALL_DOC_ROUTES) {
    await page.goto(route);
    expect(await page.evaluate(() => document.documentElement.scrollWidth), route).toBeLessThanOrEqual(360);
  }
});
