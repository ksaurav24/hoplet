'use client';

import { useEffect, useId, useRef, useState, type KeyboardEvent } from 'react';
import { ArrowUpRight, Check, ChevronDown, Copy } from 'lucide-react';
import {
  LOCAL_MCP_TARGET,
  SKILL_GITHUB_URL,
  mcpInstallLinks,
  normalizeMcpUrl,
  skillInstallCommands,
  type McpInstallClientId,
} from '@/lib/mcp-install';
import { cn } from '@/lib/cn';

type McpMode = 'remote' | 'local';

interface McpInstallProps {
  defaultMode?: McpMode;
  defaultUrl?: string;
  className?: string;
}

const REMOTE_CLIENTS: readonly { id: McpInstallClientId; label: string }[] = [
  { id: 'cursor', label: 'Cursor' },
  { id: 'vscode', label: 'VS Code' },
  { id: 'vscode-insiders', label: 'VS Code Insiders' },
  { id: 'lmstudio', label: 'LM Studio' },
  { id: 'claude', label: 'Claude' },
];

const LOCAL_CLIENTS: readonly { id: McpInstallClientId; label: string }[] = [
  { id: 'cursor', label: 'Cursor' },
  { id: 'vscode', label: 'VS Code' },
  { id: 'vscode-insiders', label: 'VS Code Insiders' },
  { id: 'lmstudio', label: 'LM Studio' },
];

const WEB_CLIENT_STEPS = [
  {
    id: 'chatgpt',
    label: 'ChatGPT',
    steps: [
      'Turn on Developer mode in Settings → Security and login.',
      'In Settings → Plugins, add an app, paste the URL, and choose OAuth.',
    ],
    note: undefined,
  },
  {
    id: 'gemini',
    label: 'Gemini',
    steps: [
      'Open gemini.google.com on a computer.',
      'Go to Settings → Connected Apps → Custom apps → Add a custom app and paste the URL.',
    ],
    note: 'Personal Google accounts in the US, 18+, with History turned on.',
  },
] as const;

const MODE_TABS: readonly { id: McpMode; label: string }[] = [
  { id: 'remote', label: 'Hosted' },
  { id: 'local', label: 'On this computer' },
];

function InlineCopyButton({
  text,
  label,
  disabled = false,
}: {
  text: string;
  label: string;
  disabled?: boolean;
}) {
  const [status, setStatus] = useState<'idle' | 'copied' | 'failed'>('idle');
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(
    () => () => {
      if (timer.current) clearTimeout(timer.current);
    },
    [],
  );

  async function onCopy() {
    if (disabled) return;
    if (timer.current) clearTimeout(timer.current);
    try {
      if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
      await navigator.clipboard.writeText(text);
      setStatus('copied');
      timer.current = setTimeout(() => setStatus('idle'), 2000);
    } catch {
      setStatus('failed');
      timer.current = setTimeout(() => setStatus('idle'), 3000);
    }
  }

  const Icon = status === 'copied' ? Check : Copy;
  return (
    <span className="inline-flex shrink-0 items-center">
      <button
        type="button"
        onClick={onCopy}
        disabled={disabled}
        aria-label={label}
        className={cn(
          'inline-flex min-h-11 items-center gap-1.5 rounded-md border border-border bg-background px-3 text-[13px] font-medium text-foreground transition-colors duration-150 sm:min-h-9',
          disabled
            ? 'cursor-not-allowed opacity-45'
            : 'cursor-pointer hover:bg-hover active:scale-[0.98] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring',
        )}
      >
        <Icon className="size-3.5" aria-hidden="true" />
        <span>
          {status === 'copied' ? 'Copied' : status === 'failed' ? 'Failed' : 'Copy'}
        </span>
      </button>
      <span className="sr-only" aria-live="polite">
        {status === 'copied'
          ? 'Copied to clipboard.'
          : status === 'failed'
            ? 'Copy failed. Select the text manually.'
            : ''}
      </span>
    </span>
  );
}

function CommandRow({
  label,
  command,
  copyLabel,
  disabled = false,
}: {
  label: string;
  command: string;
  copyLabel: string;
  disabled?: boolean;
}) {
  return (
    <div className="flex flex-col gap-2 py-3.5 first:pt-0 last:pb-0 sm:flex-row sm:items-center sm:justify-between sm:gap-4">
      <div className="min-w-0 flex-1">
        <p className="text-[13px] font-medium text-foreground">{label}</p>
        <code className="mt-1 block font-mono text-[12.5px] leading-relaxed text-muted-foreground break-words [overflow-wrap:anywhere] select-all">
          {command}
        </code>
      </div>
      <InlineCopyButton text={command} label={copyLabel} disabled={disabled} />
    </div>
  );
}

export function McpInstall({
  defaultMode = 'remote',
  defaultUrl = '',
  className,
}: McpInstallProps) {
  const [mode, setMode] = useState<McpMode>(defaultMode);
  const [address, setAddress] = useState(defaultUrl);
  const baseId = useId();
  const inputId = `${baseId}-server-url`;
  const helpId = `${baseId}-server-help`;

  const trimmed = address.trim();
  const normalizedUrl = normalizeMcpUrl(address);
  const hasAddress = trimmed.length > 0;
  const isRemoteValid = normalizedUrl !== null;

  const remoteLinks = normalizedUrl
    ? mcpInstallLinks({ kind: 'remote', url: normalizedUrl })
    : [];
  const localLinks = mcpInstallLinks(LOCAL_MCP_TARGET);

  const remoteLinkById = new Map(remoteLinks.map((link) => [link.id, link]));
  const localLinkById = new Map(localLinks.map((link) => [link.id, link]));

  const displayUrl = normalizedUrl ?? 'https://your-server/mcp';

  const remoteCommands = [
    {
      label: 'Claude Code',
      command: `claude mcp add --transport http hoplet ${displayUrl}`,
      copyLabel: 'Copy Claude Code remote command',
    },
    {
      label: 'Codex',
      command: `codex mcp add hoplet --url ${displayUrl}`,
      copyLabel: 'Copy Codex remote command',
    },
    {
      label: 'Gemini CLI',
      command: `gemini mcp add --transport http hoplet ${displayUrl}`,
      copyLabel: 'Copy Gemini CLI remote command',
    },
  ];

  const localCommands = [
    {
      label: 'Claude Code',
      command: 'claude mcp add hoplet -- hoplet mcp',
      copyLabel: 'Copy Claude Code local command',
    },
    {
      label: 'Codex',
      command: 'codex mcp add hoplet -- hoplet mcp',
      copyLabel: 'Copy Codex local command',
    },
    {
      label: 'Gemini CLI',
      command: 'gemini mcp add hoplet hoplet mcp',
      copyLabel: 'Copy Gemini CLI local command',
    },
  ];

  const skillCommands = skillInstallCommands();

  const jsonConfig =
    mode === 'remote'
      ? JSON.stringify({ mcpServers: { hoplet: { url: displayUrl } } }, null, 2)
      : JSON.stringify(
          {
            mcpServers: {
              hoplet: {
                command: LOCAL_MCP_TARGET.kind === 'local' ? LOCAL_MCP_TARGET.command : 'hoplet',
                args: LOCAL_MCP_TARGET.kind === 'local' ? [...LOCAL_MCP_TARGET.args] : ['mcp'],
              },
            },
          },
          null,
          2,
        );

  function onTabKeyDown(e: KeyboardEvent<HTMLDivElement>) {
    const idx = MODE_TABS.findIndex((t) => t.id === mode);
    let next = -1;
    if (e.key === 'ArrowRight') next = (idx + 1) % MODE_TABS.length;
    if (e.key === 'ArrowLeft') next = (idx - 1 + MODE_TABS.length) % MODE_TABS.length;
    if (e.key === 'Home') next = 0;
    if (e.key === 'End') next = MODE_TABS.length - 1;
    if (next < 0) return;
    e.preventDefault();
    const target = MODE_TABS[next];
    setMode(target.id);
    document.getElementById(`${baseId}-tab-${target.id}`)?.focus();
  }

  return (
    <div
      className={cn(
        'not-prose min-w-0 overflow-hidden rounded-xl border border-border bg-card text-card-foreground',
        className,
      )}
    >
      <div
        role="tablist"
        aria-label="MCP connection mode"
        onKeyDown={onTabKeyDown}
        className="flex flex-wrap border-b border-border bg-muted/40 px-2 sm:px-4"
      >
        {MODE_TABS.map((tab) => {
          const selected = mode === tab.id;
          return (
            <button
              key={tab.id}
              id={`${baseId}-tab-${tab.id}`}
              role="tab"
              type="button"
              aria-selected={selected}
              aria-controls={`${baseId}-panel-${tab.id}`}
              tabIndex={selected ? 0 : -1}
              onClick={() => setMode(tab.id)}
              className={cn(
                'relative -mb-px inline-flex min-h-11 cursor-pointer items-center border-b-2 px-3 py-2 text-[14px] font-medium transition-colors duration-150 sm:px-4 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring',
                selected
                  ? 'border-foreground text-foreground'
                  : 'border-transparent text-muted-foreground hover:text-foreground',
              )}
            >
              {tab.label}
            </button>
          );
        })}
      </div>

      {mode === 'remote' ? (
        <div
          id={`${baseId}-panel-remote`}
          role="tabpanel"
          aria-labelledby={`${baseId}-tab-remote`}
          className="flex min-w-0 flex-col divide-y divide-border"
        >
          <div className="flex flex-col gap-3 p-4 sm:p-6">
            <div className="flex flex-col gap-1.5">
              <label htmlFor={inputId} className="text-[14px] font-medium text-foreground">
                Server address
              </label>
              <input
                id={inputId}
                type="text"
                inputMode="url"
                autoComplete="url"
                spellCheck={false}
                value={address}
                onChange={(e) => setAddress(e.target.value)}
                placeholder="hoplet.example.com"
                aria-invalid={hasAddress && !isRemoteValid}
                aria-describedby={helpId}
                className="min-h-11 w-full max-w-md rounded-lg border border-input bg-background px-3.5 text-[15px] text-foreground placeholder:text-muted-foreground/70 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring"
              />
            </div>

            <div id={helpId} className="flex flex-col gap-1 text-[13.5px] leading-relaxed text-muted-foreground">
              <p>
                Your address never leaves this browser. Turn on Remote MCP in{' '}
                <strong className="font-medium text-foreground">Settings → Connections</strong> first.
                Install links never carry a token.
              </p>
              {normalizedUrl ? (
                <p className="text-foreground">
                  <span>Endpoint:</span>
                  <code className="ml-1.5 font-mono text-[13px] break-words [overflow-wrap:anywhere]">
                    {normalizedUrl}
                  </code>
                </p>
              ) : hasAddress ? (
                <p className="text-destructive" role="alert">
                  Enter a valid HTTP or HTTPS server address without a username or password, like hoplet.example.com.
                </p>
              ) : (
                <p>Enter your server address to enable the one-click buttons below.</p>
              )}
            </div>
          </div>

          <div className="flex flex-col gap-3 p-4 sm:p-6">
            <p className="text-[13px] font-medium text-muted-foreground">Add with one click</p>
            <div className="flex flex-wrap gap-2">
              {REMOTE_CLIENTS.map((client) => {
                const link = remoteLinkById.get(client.id);
                if (!link) {
                  return (
                    <button
                      key={client.id}
                      type="button"
                      disabled
                      className="inline-flex min-h-11 cursor-not-allowed items-center gap-1.5 rounded-lg border border-border bg-muted/40 px-4 text-[14px] font-medium text-muted-foreground opacity-55"
                    >
                      <span>Add to {client.label}</span>
                      <ArrowUpRight className="size-3.5" aria-hidden="true" />
                    </button>
                  );
                }
                const isExternalHttp = link.href.startsWith('https://');
                return (
                  <a
                    key={client.id}
                    href={link.href}
                    {...(isExternalHttp ? { target: '_blank', rel: 'noreferrer' } : {})}
                    className="inline-flex min-h-11 items-center gap-1.5 rounded-lg border border-border bg-background px-4 text-[14px] font-medium text-foreground transition-colors duration-150 hover:bg-hover active:scale-[0.98] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                  >
                    <span>Add to {client.label}</span>
                    <ArrowUpRight className="size-3.5 text-muted-foreground" aria-hidden="true" />
                  </a>
                );
              })}
            </div>
            {!isRemoteValid && (
              <p className="text-[13px] text-muted-foreground">
                Buttons stay disabled until a valid server address is entered above.
              </p>
            )}
          </div>

          <div className="flex flex-col p-4 sm:p-6">
            <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
              <p className="text-[13px] font-medium text-muted-foreground">Terminal clients</p>
              {!isRemoteValid && (
                <p className="text-[12.5px] text-muted-foreground">
                  Enter your server address to fill in the URL.
                </p>
              )}
            </div>
            <div className="flex flex-col divide-y divide-border">
              {remoteCommands.map((item) => (
                <CommandRow
                  key={item.label}
                  label={item.label}
                  command={item.command}
                  copyLabel={item.copyLabel}
                  disabled={!isRemoteValid}
                />
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 divide-y divide-border sm:grid-cols-2 sm:divide-x sm:divide-y-0">
            {WEB_CLIENT_STEPS.map((client) => (
              <div key={client.id} className="flex min-w-0 flex-col gap-2.5 p-4 sm:p-6">
                <p className="text-[14px] font-semibold text-foreground">{client.label}</p>
                <ol className="flex list-decimal flex-col gap-1.5 pl-4 text-[13.5px] leading-relaxed text-muted-foreground">
                  {client.steps.map((step) => (
                    <li key={step}>{step}</li>
                  ))}
                </ol>
                {client.note && (
                  <p className="text-[12.5px] leading-relaxed text-muted-foreground">
                    {client.note}
                  </p>
                )}
              </div>
            ))}
          </div>

          <details className="group p-4 sm:px-6 sm:py-4">
            <summary className="flex min-h-11 cursor-pointer list-none items-center justify-between gap-2 text-[13.5px] font-medium text-muted-foreground hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring [&::-webkit-details-marker]:hidden">
              <span>Nothing happened? Copy the JSON config</span>
              <ChevronDown
                className="size-4 shrink-0 transition-transform duration-150 group-open:rotate-180"
                aria-hidden="true"
              />
            </summary>
            <div className="mt-3 flex flex-col gap-3">
              <div className="flex items-start justify-between gap-3 rounded-lg border border-border bg-background p-3.5">
                <pre className="min-w-0 flex-1 overflow-x-auto font-mono text-[12.5px] leading-relaxed text-foreground">
                  <code>{jsonConfig}</code>
                </pre>
                <InlineCopyButton
                  text={jsonConfig}
                  label="Copy remote MCP JSON config"
                  disabled={!isRemoteValid}
                />
              </div>
              {!isRemoteValid && (
                <p className="text-[12.5px] text-muted-foreground">
                  Enter a valid server address above before copying.
                </p>
              )}
            </div>
          </details>
        </div>
      ) : (
        <div
          id={`${baseId}-panel-local`}
          role="tabpanel"
          aria-labelledby={`${baseId}-tab-local`}
          className="flex min-w-0 flex-col divide-y divide-border"
        >
          <div className="flex flex-col gap-2 p-4 sm:p-6">
            <p className="text-[14px] leading-relaxed text-muted-foreground">
              Runs <code className="font-mono text-[13px] text-foreground">hoplet mcp</code> over stdio.
              Install the{' '}
              <a
                href="/download/#cli"
                className="text-foreground underline underline-offset-4 hover:opacity-80"
              >
                hoplet CLI
              </a>{' '}
              and sign in on this computer first. Claude web connectors require a hosted URL.
            </p>
          </div>

          <div className="flex flex-col gap-3 p-4 sm:p-6">
            <p className="text-[13px] font-medium text-muted-foreground">Add with one click</p>
            <div className="flex flex-wrap gap-2">
              {LOCAL_CLIENTS.map((client) => {
                const link = localLinkById.get(client.id);
                if (!link) return null;
                return (
                  <a
                    key={client.id}
                    href={link.href}
                    className="inline-flex min-h-11 items-center gap-1.5 rounded-lg border border-border bg-background px-4 text-[14px] font-medium text-foreground transition-colors duration-150 hover:bg-hover active:scale-[0.98] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                  >
                    <span>Add to {client.label}</span>
                    <ArrowUpRight className="size-3.5 text-muted-foreground" aria-hidden="true" />
                  </a>
                );
              })}
            </div>
          </div>

          <div className="flex flex-col p-4 sm:p-6">
            <p className="mb-3 text-[13px] font-medium text-muted-foreground">Terminal clients</p>
            <div className="flex flex-col divide-y divide-border">
              {localCommands.map((item) => (
                <CommandRow
                  key={item.label}
                  label={item.label}
                  command={item.command}
                  copyLabel={item.copyLabel}
                />
              ))}
            </div>
          </div>

          <details className="group p-4 sm:px-6 sm:py-4">
            <summary className="flex min-h-11 cursor-pointer list-none items-center justify-between gap-2 text-[13.5px] font-medium text-muted-foreground hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring [&::-webkit-details-marker]:hidden">
              <span>Nothing happened? Copy the JSON config</span>
              <ChevronDown
                className="size-4 shrink-0 transition-transform duration-150 group-open:rotate-180"
                aria-hidden="true"
              />
            </summary>
            <div className="mt-3 flex items-start justify-between gap-3 rounded-lg border border-border bg-background p-3.5">
              <pre className="min-w-0 flex-1 overflow-x-auto font-mono text-[12.5px] leading-relaxed text-foreground">
                <code>{jsonConfig}</code>
              </pre>
              <InlineCopyButton text={jsonConfig} label="Copy local MCP JSON config" />
            </div>
          </details>
        </div>
      )}

      <div className="flex flex-col border-t border-border p-4 sm:p-6">
        <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
          <p className="text-[13px] font-medium text-foreground">Agent skill</p>
          <a
            href={SKILL_GITHUB_URL}
            target="_blank"
            rel="noreferrer"
            className="text-[12.5px] text-muted-foreground underline underline-offset-4 hover:text-foreground"
          >
            skills/hoplet (SKILL.md + 4 sub-skills)
          </a>
        </div>
        <div className="flex flex-col divide-y divide-border">
          {skillCommands.map((item) => (
            <CommandRow
              key={item.id}
              label={`${item.label} (${item.targetDir})`}
              command={item.command}
              copyLabel={`Copy ${item.label} skill install command`}
            />
          ))}
        </div>
      </div>
    </div>
  );
}
