/**
 * One-click "add Hoplet" links for MCP clients.
 *
 * Links end up in browser history and chat logs, so a target never carries a token.
 * Keep docs/lib/mcp-install.ts identical: docs is a separate project and validate-docs compares them.
 */
export type McpTarget =
  | { kind: 'remote'; url: string }
  | { kind: 'local'; command: string; args: readonly string[] }

export type McpInstallClientId = 'cursor' | 'vscode' | 'vscode-insiders' | 'lmstudio' | 'claude'

export interface McpInstallLink {
  id: McpInstallClientId
  label: string
  href: string
}

export const LOCAL_MCP_TARGET: McpTarget = { kind: 'local', command: 'hoplet', args: ['mcp'] }

const SERVER_NAME = 'hoplet'

function base64(text: string): string {
  let binary = ''
  for (const byte of new TextEncoder().encode(text)) binary += String.fromCharCode(byte)
  return btoa(binary)
}

/** Turns what someone typed ("hoplet.example.com") into the server's MCP URL, or null if it can't be one. */
export function normalizeMcpUrl(input: string): string | null {
  const text = input.trim()
  if (!text) return null
  let url: URL
  try {
    url = new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(text) ? text : `https://${text}`)
  } catch {
    return null
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null
  if (url.username || url.password) return null
  return `${url.origin}/mcp`
}

/** Links that open a client with Hoplet filled in. The person still confirms there. */
export const SKILL_REPO_URL = 'https://github.com/hoplet-org/hoplet.git'
export const SKILL_SUBPATH = 'skills/hoplet'
export const SKILL_GITHUB_URL = 'https://github.com/hoplet-org/hoplet/tree/main/skills/hoplet'

export type SkillInstallClientId = 'claude-code' | 'cursor' | 'codex' | 'gemini-cli'

export interface SkillInstallCommand {
  id: SkillInstallClientId
  label: string
  targetDir: string
  command: string
}

const SKILL_CLIENTS: readonly { id: SkillInstallClientId; label: string; targetDir: string }[] = [
  { id: 'claude-code', label: 'Claude Code', targetDir: '~/.claude/skills/hoplet' },
  { id: 'cursor', label: 'Cursor', targetDir: '~/.cursor/skills/hoplet' },
  { id: 'codex', label: 'Codex', targetDir: '~/.agents/skills/hoplet' },
  { id: 'gemini-cli', label: 'Gemini CLI', targetDir: '~/.gemini/skills/hoplet' },
]

/** Copyable shell commands that install the `skills/hoplet` hub-and-spoke pack for each agent harness. */
export function skillInstallCommands(): SkillInstallCommand[] {
  return SKILL_CLIENTS.map((client) => ({
    ...client,
    // The subshell owns the temp clone: its EXIT trap removes it on success and on failure.
    // `cp -R dir/.` refreshes the pack's files in place and never deletes files the user added.
    command:
      `(tmp=$(mktemp -d) && trap 'rm -rf "$tmp"' EXIT` +
      ` && git clone --depth 1 --filter=blob:none --sparse ${SKILL_REPO_URL} "$tmp"` +
      ` && git -C "$tmp" sparse-checkout set ${SKILL_SUBPATH}` +
      ` && mkdir -p ${client.targetDir}` +
      ` && cp -R "$tmp"/${SKILL_SUBPATH}/. ${client.targetDir}/)`,
  }))
}

export function mcpInstallLinks(target: McpTarget): McpInstallLink[] {
  const transport =
    target.kind === 'remote'
      ? { url: target.url }
      : { command: target.command, args: [...target.args] }
  const config = encodeURIComponent(base64(JSON.stringify(transport)))
  const vscode = encodeURIComponent(
    JSON.stringify({
      name: SERVER_NAME,
      type: target.kind === 'remote' ? 'http' : 'stdio',
      ...transport,
    }),
  )
  const links: McpInstallLink[] = [
    {
      id: 'cursor',
      label: 'Cursor',
      href: `cursor://anysphere.cursor-deeplink/mcp/install?name=${SERVER_NAME}&config=${config}`,
    },
    { id: 'vscode', label: 'VS Code', href: `vscode:mcp/install?${vscode}` },
    { id: 'vscode-insiders', label: 'VS Code Insiders', href: `vscode-insiders:mcp/install?${vscode}` },
    { id: 'lmstudio', label: 'LM Studio', href: `lmstudio://add_mcp?name=${SERVER_NAME}&config=${config}` },
  ]
  if (target.kind === 'remote') {
    links.push({
      id: 'claude',
      label: 'Claude',
      href: `https://claude.ai/customize/connectors?modal=add-custom-connector&connectorName=Hoplet&connectorUrl=${encodeURIComponent(target.url)}`,
    })
  }
  return links
}
