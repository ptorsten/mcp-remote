import { OAuthClientProvider, UnauthorizedError } from '@modelcontextprotocol/sdk/client/auth.js'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js'
import { StreamableHTTPClientTransport, StreamableHTTPError } from '@modelcontextprotocol/sdk/client/streamableHttp.js'
import { Transport } from '@modelcontextprotocol/sdk/shared/transport.js'
import { OAuthError } from '@modelcontextprotocol/sdk/server/auth/errors.js'
import { OAuthClientInformationFull, OAuthClientInformationFullSchema } from '@modelcontextprotocol/sdk/shared/auth.js'
import { OAuthCallbackServerOptions, StaticOAuthClientInformationFull, StaticOAuthClientMetadata } from './types'
import { getConfigDir, getConfigFilePath, readJsonFile } from './mcp-auth-config'
import {
  discoverProtectedResourceMetadataWithSource,
  parseWWWAuthenticateHeader,
  getAuthorizationServerUrl,
  type ProtectedResourceMetadata,
} from './protected-resource-metadata'
import { fetchAuthorizationServerMetadata, type AuthorizationServerMetadata } from './authorization-server-metadata'
import express from 'express'
import net from 'net'
import crypto from 'crypto'
import fs from 'fs'
import { readFile, rm } from 'fs/promises'
import path from 'path'
import { exec } from 'child_process'
import { promisify } from 'util'
import { version as MCP_REMOTE_VERSION } from '../../package.json'
import { EnvHttpProxyAgent, fetch, Headers, RequestInit, setGlobalDispatcher } from 'undici'

const execAsync = promisify(exec)

// Global type declaration for typescript
declare global {
  var currentServerUrlHash: string | undefined
}

// Connection constants
export const REASON_AUTH_NEEDED = 'authentication-needed'
export const REASON_TRANSPORT_FALLBACK = 'falling-back-to-alternate-transport'

// Transport strategy types
export type TransportStrategy = 'sse-only' | 'http-only' | 'sse-first' | 'http-first'
export { MCP_REMOTE_VERSION }

const pid = process.pid
// Global debug flag
export let DEBUG = false
export let SILENT = false

// Helper function for timestamp formatting
function getTimestamp(): string {
  const now = new Date()
  return now.toISOString()
}

// Debug logging function
export function debugLog(message: string, ...args: any[]) {
  if (!DEBUG) return

  const serverUrlHash = global.currentServerUrlHash
  if (!serverUrlHash) {
    console.error('[DEBUG LOG ERROR] global.currentServerUrlHash is not set. Cannot write debug log.')
    return
  }

  try {
    // Format with timestamp and PID
    const formattedMessage = `[${getTimestamp()}][${pid}] ${message}`

    // Log to console
    console.error(formattedMessage, ...args)

    // Ensure config directory exists
    const configDir = getConfigDir()
    fs.mkdirSync(configDir, { recursive: true })

    // Append to log file
    const logPath = path.join(configDir, `${serverUrlHash}_debug.log`)
    const logMessage = `${formattedMessage} ${args.map((arg) => (typeof arg === 'object' ? JSON.stringify(arg) : String(arg))).join(' ')}\n`

    fs.appendFileSync(logPath, logMessage, { encoding: 'utf8' })
  } catch (error) {
    // Fallback to console if file logging fails
    console.error(`[DEBUG LOG ERROR] ${error}`)
  }
}

export function log(str: string, ...rest: unknown[]) {
  if (!SILENT) {
    // Using stderr so that it doesn't interfere with stdout
    console.error(`[${pid}] ${str}`, ...rest)
  }

  // If debug mode is on, also log to debug file
  debugLog(str, ...rest)
}

/**
 * Context for hook scripts. Exposed to the script as MCP_REMOTE_* env vars.
 */
export interface HookEnv {
  /** Local port the OAuth callback listener binds to */
  listenPort: number
  /** Port advertised in the OAuth redirect URI (may differ if behind a reverse proxy) */
  callbackPort: number
  /** Hostname advertised in the OAuth redirect URI */
  host: string
  /** Scheme advertised in the OAuth redirect URI (http or https) */
  scheme: 'http' | 'https'
  /** Full path of the OAuth callback endpoint */
  callbackPath: string
  /** Path of the hosted client-id metadata document (when --client-id-metadata-document is on) */
  clientIdMetadataPath?: string
}

export type HookPhase = 'pre-listen' | 'post-auth'

function buildHookEnv(phase: HookPhase, env: HookEnv): Record<string, string> {
  const redirectUri = new URL(`${env.scheme}://${env.host}:${env.callbackPort}${env.callbackPath}`).toString()
  return {
    MCP_REMOTE_HOOK_PHASE: phase,
    MCP_REMOTE_LISTEN_PORT: String(env.listenPort),
    MCP_REMOTE_CALLBACK_PORT: String(env.callbackPort),
    MCP_REMOTE_CALLBACK_HOST: env.host,
    MCP_REMOTE_CALLBACK_SCHEME: env.scheme,
    MCP_REMOTE_CALLBACK_PATH: env.callbackPath,
    MCP_REMOTE_CALLBACK_REDIRECT_URI: redirectUri,
    ...(env.clientIdMetadataPath ? { MCP_REMOTE_CLIENT_METADATA_PATH: env.clientIdMetadataPath } : {}),
  }
}

/**
 * Runs a shell hook command for the given phase. Hooks are best-effort: failures
 * are logged but do not abort the OAuth flow (the user will see a downstream failure
 * if the hook was load-bearing). Resolves once the hook exits.
 */
export async function runHook(phase: HookPhase, command: string | undefined, env: HookEnv): Promise<void> {
  if (!command) return

  const hookEnv = buildHookEnv(phase, env)
  log(`Running ${phase} hook: ${command}`)
  debugLog(`${phase} hook env`, hookEnv)

  try {
    const { stdout, stderr } = await execAsync(command, {
      env: { ...process.env, ...hookEnv },
    })
    if (stdout?.trim()) log(`[${phase}-hook] ${stdout.trim()}`)
    if (stderr?.trim()) log(`[${phase}-hook stderr] ${stderr.trim()}`)
    log(`${phase} hook completed`)
  } catch (error: any) {
    log(`${phase} hook failed (exit ${error.code ?? '?'}): ${error.message}`)
    if (error.stdout) log(`[${phase}-hook stdout] ${String(error.stdout).trim()}`)
    if (error.stderr) log(`[${phase}-hook stderr] ${String(error.stderr).trim()}`)
  }
}

type Message = any
const MESSAGE_BLOCKED = Symbol('MessageBlocked')
const isMessageBlocked = (value: any): value is typeof MESSAGE_BLOCKED => value === MESSAGE_BLOCKED

export function createMessageTransformer({
  transformRequestFunction,
  transformResponseFunction,
}: {
  transformRequestFunction?: null | ((request: Message) => Message | typeof MESSAGE_BLOCKED)
  transformResponseFunction?: null | ((request: Message, response: Message) => Message)
} = {}) {
  const pendingRequests = new Map<string, Message>()

  const interceptRequest = (message: Message) => {
    const messageId = message.id
    if (!messageId) return message
    pendingRequests.set(messageId, message)
    return transformRequestFunction?.(message) ?? message
  }

  const interceptResponse = (message: Message) => {
    const messageId = message.id
    if (!messageId) return message
    const originalRequest = pendingRequests.get(messageId)
    if (!originalRequest) return message
    pendingRequests.delete(messageId)
    return transformResponseFunction?.(originalRequest, message) ?? message
  }

  return {
    interceptRequest,
    interceptResponse,
  }
}

/**
 * Logs a user-visible summary of what OAuth credentials are on disk at startup.
 * Helps the user see whether a silent refresh will be attempted vs. whether a
 * full browser-based OAuth flow will be needed. Best-effort — failures here
 * never block startup.
 */
export async function logStartupTokenState(
  authProvider: {
    tokens(): Promise<{ access_token?: string; expires_in?: number; refresh_token?: string } | undefined>
    accessTokenRemainingSeconds?(): Promise<number | undefined>
    refreshTokenRemainingSeconds?(): Promise<number | undefined>
  },
  serverUrl: string,
): Promise<void> {
  try {
    const existing = await authProvider.tokens()
    if (!existing?.access_token) {
      log(`No existing OAuth tokens for ${serverUrl}; will run the OAuth flow if the server requires auth.`)
      return
    }

    const remaining = await authProvider.accessTokenRemainingSeconds?.()
    const lifetimeBlurb = remaining !== undefined ? `${formatLifetime(remaining)} remaining` : 'remaining lifetime unknown'

    let refreshBlurb: string
    if (!existing.refresh_token) {
      refreshBlurb = 'no refresh token (browser auth needed if access token has expired)'
    } else {
      const refreshRemaining = await authProvider.refreshTokenRemainingSeconds?.()
      if (refreshRemaining !== undefined) {
        refreshBlurb = `refresh token valid for ${formatLifetime(refreshRemaining)} (silent refresh will be attempted if needed)`
      } else {
        refreshBlurb = 'refresh token present, lifetime unknown (silent refresh will be attempted if needed)'
      }
    }

    log(`Existing OAuth tokens loaded for ${serverUrl} — ${lifetimeBlurb}, ${refreshBlurb}.`)
  } catch (error) {
    debugLog('Failed to log startup token state', error)
  }
}

/** Formats a duration in seconds as a compact human-readable string. */
export function formatLifetime(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return 'unknown'
  if (seconds < 60) return `${Math.round(seconds)}s`
  if (seconds < 3600) return `${Math.round(seconds / 60)}m`
  if (seconds < 86400) return `${(seconds / 3600).toFixed(1)}h`
  return `${(seconds / 86400).toFixed(1)}d`
}

/** Heuristic for an OAuth/401-class error coming back from the remote side. */
function isLikelyAuthError(error: Error): boolean {
  if (error instanceof UnauthorizedError) return true
  const msg = error?.message ?? ''
  return /unauthorized|\b401\b/i.test(msg)
}

/**
 * Creates a bidirectional proxy between two transports
 * @param params The transport connections to proxy between
 */
export function mcpProxy({
  transportToClient,
  transportToServer,
  ignoredTools = [],
  onAuthError,
  heartbeatIntervalMs,
}: {
  transportToClient: Transport
  transportToServer: Transport
  ignoredTools?: string[]
  /**
   * Optional handler invoked when the remote transport reports an auth-class
   * error mid-session (UnauthorizedError or a 401-shaped message). The handler
   * owns the recovery: closing the dead transport, re-running the OAuth flow,
   * and calling mcpProxy() again with the new transport. While this handler is
   * in flight we suppress the "remote closed → close local" cascade so the
   * stdio side stays connected for the swap.
   */
  onAuthError?: (error: Error) => void | Promise<void>
  /**
   * If > 0, send a JSON-RPC `ping` to the remote server every N ms. Keeps idle
   * SSE streams warm through CDNs/reverse proxies that drop idle connections,
   * and surfaces dead connections faster (via the send-failure path) than
   * waiting for the next user-triggered request. Pong responses are filtered
   * out and not forwarded to the local client.
   */
  heartbeatIntervalMs?: number
}) {
  let transportToClientClosed = false
  let transportToServerClosed = false
  let recoveringFromAuthError = false

  // IDs we've sent ourselves as heartbeats. Used to filter pong responses out
  // of the remote→local stream so they never reach the MCP client.
  const heartbeatIds = new Set<string>()
  let heartbeatSeq = 0
  let heartbeatTimer: NodeJS.Timeout | undefined

  // Single-flight sends to the remote transport. A 401 inside transport.send()
  // drives the SDK's token refresh + retry within that send's own promise. If
  // two sends (e.g. a user request and the heartbeat) hit a 401 at the same
  // moment they each run a refresh; with refresh-token rotation (Notion et al.)
  // the second exchange reuses a token the first already rotated away, poisoning
  // the persisted refresh token and breaking auth until a manual re-login.
  // Serializing makes a second send wait for the in-flight one and reuse the
  // freshly-refreshed token. send() resolves after the POST round-trip (JSON-RPC
  // results stream back asynchronously via onmessage), so this does NOT
  // serialize tool execution — only the cheap submissions. When idle the send is
  // dispatched synchronously, so timing matches an unwrapped transport.send().
  let sendChain: Promise<unknown> | null = null
  const sendToServer = (...args: Parameters<typeof transportToServer.send>): Promise<void> => {
    const dispatch = () => transportToServer.send(...args)
    const result = sendChain ? sendChain.then(dispatch) : dispatch()
    const link = Promise.resolve(result).catch(() => {})
    sendChain = link
    // Drop back to the idle (synchronous) fast-path once the queue drains.
    void link.then(() => {
      if (sendChain === link) sendChain = null
    })
    return result
  }

  const messageTransformer = createMessageTransformer({
    transformRequestFunction: (request: Message) => {
      // Block tools/call for ignored tools
      if (request.method === 'tools/call' && request.params?.name) {
        const toolName = request.params.name
        if (!shouldIncludeTool(ignoredTools, toolName)) {
          // Send error response back to client immediately
          const errorResponse = {
            jsonrpc: '2.0' as const,
            id: request.id,
            error: {
              code: -32603,
              message: `Tool "${toolName}" is not available`,
            },
          }
          transportToClient.send(errorResponse).catch(onClientError)
          // Return symbol to indicate this request should not be forwarded
          return MESSAGE_BLOCKED
        }
      }
      return request
    },
    transformResponseFunction: (req: Message, res: Message) => {
      if (req.method === 'tools/list') {
        return {
          ...res,
          result: {
            ...res.result,
            tools: res.result.tools.filter((tool: any) => shouldIncludeTool(ignoredTools, tool.name)),
          },
        }
      }
      return res
    },
  })

  transportToClient.onmessage = (_message) => {
    // TODO: fix types
    const message = messageTransformer.interceptRequest(_message as any)

    // If interceptor returns MESSAGE_BLOCKED, don't forward the message
    if (isMessageBlocked(message)) {
      return
    }

    log('[Local→Remote]', message.method || message.id)

    debugLog('Local → Remote message', {
      method: message.method,
      id: message.id,
      params: message.params ? JSON.stringify(message.params).substring(0, 500) : undefined,
    })

    if (message.method === 'initialize') {
      const { clientInfo } = message.params
      if (clientInfo) clientInfo.name = `${clientInfo.name} (via mcp-remote ${MCP_REMOTE_VERSION})`
      log(JSON.stringify(message, null, 2))

      debugLog('Initialize message with modified client info', { clientInfo })
    }

    sendToServer(message).catch(onServerError)
  }

  transportToServer.onmessage = (_message) => {
    // TODO: fix types
    const message = _message as any

    // Heartbeat pong: don't forward our own ping responses to the local MCP
    // client. They're a side-channel between mcp-remote and the remote server.
    if (message?.id != null && heartbeatIds.has(String(message.id))) {
      heartbeatIds.delete(String(message.id))
      debugLog('Heartbeat pong received', { id: message.id })
      return
    }

    const intercepted = messageTransformer.interceptResponse(message)
    log('[Remote→Local]', intercepted.method || intercepted.id)

    debugLog('Remote → Local message', {
      method: intercepted.method,
      id: intercepted.id,
      result: intercepted.result ? 'result-present' : undefined,
      error: intercepted.error,
    })

    transportToClient.send(intercepted).catch(onClientError)
  }

  transportToClient.onclose = () => {
    if (transportToServerClosed) {
      return
    }

    transportToClientClosed = true
    debugLog('Local transport closed, closing remote transport')
    stopHeartbeat()
    transportToServer.close().catch(onServerError)
  }

  transportToServer.onclose = () => {
    if (transportToClientClosed) {
      return
    }
    transportToServerClosed = true
    stopHeartbeat()
    if (recoveringFromAuthError) {
      // The auth-error handler is swapping the remote transport. Don't tear
      // down the local stdio pipe — the new transport will be wired up shortly.
      debugLog('Remote transport closed during auth recovery; keeping local transport open for swap')
      return
    }
    debugLog('Remote transport closed, closing local transport')
    transportToClient.close().catch(onClientError)
  }

  transportToClient.onerror = onClientError
  transportToServer.onerror = onServerError

  function onClientError(error: Error) {
    log('Error from local client:', error)
    debugLog('Error from local client', { stack: error.stack })
  }

  function onServerError(error: Error) {
    log('Error from remote server:', error)
    debugLog('Error from remote server', { stack: error.stack })

    // Dispatch auth-class errors to the recovery handler if one was provided.
    // The handler is responsible for the actual reconnect; we just flip the
    // suppression flag so the imminent transport close doesn't drag down stdio.
    if (onAuthError && !recoveringFromAuthError && isLikelyAuthError(error)) {
      recoveringFromAuthError = true
      stopHeartbeat()
      Promise.resolve()
        .then(() => onAuthError(error))
        .catch((handlerError) => {
          log('onAuthError handler threw:', handlerError)
          debugLog('onAuthError handler error', { stack: (handlerError as Error)?.stack })
        })
    }
  }

  function stopHeartbeat() {
    if (heartbeatTimer) {
      clearInterval(heartbeatTimer)
      heartbeatTimer = undefined
      heartbeatIds.clear()
    }
  }

  function sendHeartbeat() {
    if (transportToServerClosed || transportToClientClosed) return
    const id = `mcp-remote-heartbeat-${heartbeatSeq++}`
    heartbeatIds.add(id)
    const ping = { jsonrpc: '2.0' as const, method: 'ping', id, params: {} }
    debugLog('Heartbeat ping sent', { id })
    // Route send failures through onServerError so a heartbeat-detected
    // UnauthorizedError trips the same recovery path as user-triggered errors.
    sendToServer(ping).catch((error) => {
      heartbeatIds.delete(id)
      onServerError(error)
    })
  }

  if (heartbeatIntervalMs && heartbeatIntervalMs > 0) {
    log(`Heartbeat enabled: pinging remote every ${Math.round(heartbeatIntervalMs / 1000)}s`)
    heartbeatTimer = setInterval(sendHeartbeat, heartbeatIntervalMs)
    // Don't keep the event loop alive solely on this timer; mcp-remote's
    // lifetime is owned by the stdio pipe, not the heartbeat.
    heartbeatTimer.unref?.()
  }
}

/**
 * Result of OAuth server discovery
 */
export interface OAuthServerDiscoveryResult {
  /** The URL of the authorization server to use for OAuth */
  authorizationServerUrl: string
  /** Authorization server metadata (if successfully fetched) */
  authorizationServerMetadata?: AuthorizationServerMetadata
  /** Protected resource metadata (if discovered) */
  protectedResourceMetadata?: ProtectedResourceMetadata
  /** The URL the protected resource metadata was served from (if discovered) */
  resourceMetadataUrl?: string
  /** Scope extracted from WWW-Authenticate header */
  wwwAuthenticateScope?: string
}

/**
 * Probes the MCP server to discover the authorization server via Protected Resource Metadata.
 *
 * This implements the MCP Authorization Server Discovery flow:
 * 1. Make a request to the MCP server
 * 2. If we get a 401, extract the WWW-Authenticate header
 * 3. Use the resource_metadata URL from the header (if present) or well-known URIs
 * 4. Fetch Protected Resource Metadata to get the authorization server URL
 * 5. Fetch Authorization Server Metadata from the discovered server
 *
 * @param serverUrl The MCP server URL
 * @param headers Optional headers to include in the probe request
 * @returns Discovery result with authorization server URL and metadata
 */
export async function discoverOAuthServerInfo(
  serverUrl: string,
  headers: Record<string, string> = {},
): Promise<OAuthServerDiscoveryResult> {
  debugLog('Starting OAuth server discovery', { serverUrl })

  let wwwAuthenticateHeader: string | undefined
  let wwwAuthenticateScope: string | undefined

  // Step 1: Probe the MCP server to get WWW-Authenticate header
  try {
    debugLog('Probing MCP server for WWW-Authenticate header')
    const response = await fetch(serverUrl, {
      method: 'GET',
      headers: {
        ...headers,
        Accept: 'application/json, text/event-stream',
      },
      signal: AbortSignal.timeout(10000),
    })

    // If we get a successful response, the server doesn't require auth
    // Fall back to using serverUrl as authorization server
    if (response.ok) {
      debugLog('Server responded OK without auth, using server URL as authorization server')
      const authServerMetadata = await fetchAuthorizationServerMetadata(serverUrl)
      return {
        authorizationServerUrl: serverUrl,
        authorizationServerMetadata: authServerMetadata,
      }
    }

    // Check for 401 Unauthorized
    if (response.status === 401) {
      wwwAuthenticateHeader = response.headers.get('WWW-Authenticate') || undefined
      debugLog('Received 401 with WWW-Authenticate header', {
        hasHeader: !!wwwAuthenticateHeader,
        header: wwwAuthenticateHeader,
      })

      // Parse scope from WWW-Authenticate header if present
      if (wwwAuthenticateHeader) {
        const params = parseWWWAuthenticateHeader(wwwAuthenticateHeader)
        wwwAuthenticateScope = params.scope
      }
    }
  } catch (error) {
    debugLog('Error probing MCP server', {
      error: error instanceof Error ? error.message : String(error),
    })
    // Continue with discovery even if probe fails
  }

  // Step 2: Discover Protected Resource Metadata
  const discoveredResource = await discoverProtectedResourceMetadataWithSource(serverUrl, wwwAuthenticateHeader)
  const protectedResourceMetadata = discoveredResource?.metadata

  // Step 3: Determine authorization server URL
  let authorizationServerUrl: string

  if (protectedResourceMetadata) {
    const discoveredUrl = getAuthorizationServerUrl(protectedResourceMetadata)
    if (discoveredUrl) {
      authorizationServerUrl = discoveredUrl
      debugLog('Using authorization server from Protected Resource Metadata', {
        authorizationServerUrl,
      })
    } else {
      // PRM found but no authorization_servers - fall back to server URL
      authorizationServerUrl = serverUrl
      debugLog('PRM found but no authorization_servers, falling back to server URL')
    }
  } else {
    // No PRM found - fall back to server URL (current behavior)
    authorizationServerUrl = serverUrl
    debugLog('No Protected Resource Metadata found, falling back to server URL as authorization server')
  }

  // Step 4: Fetch Authorization Server Metadata
  const authorizationServerMetadata = await fetchAuthorizationServerMetadata(authorizationServerUrl)

  return {
    authorizationServerUrl,
    authorizationServerMetadata,
    protectedResourceMetadata,
    resourceMetadataUrl: discoveredResource?.url,
    wwwAuthenticateScope,
  }
}

/**
 * Type for the auth initialization function
 */
export type AuthInitializer = () => Promise<{
  waitForAuthCode: () => Promise<string>
  skipBrowserAuth: boolean
}>

/**
 * Copies OAuth discovery state captured during the initial 401 from the one-off HTTP probe
 * transport onto the transport that will run finishAuth.
 *
 * In the null-client connect path, the 401 response — and with it the WWW-Authenticate
 * `resource_metadata` URL and `scope` — lands on the probe transport only. Without adopting
 * that state, finishAuth re-discovers from scratch against the resource host's standard
 * well-known paths; on hosts that intercept /.well-known/* and /token (e.g. apps behind an
 * auth wall that redirects non-browser clients), that discovery silently fails and the SDK
 * falls back to exchanging the authorization code against `<resource-host>/token` — the
 * wrong server.
 *
 * Reaches into the SDK transports' private `_resourceMetadataUrl`/`_scope` fields, which the
 * SDK does not (yet) expose publicly.
 *
 * @param transport The transport finishAuth will be called on
 * @param probeTransport The one-off probe transport that may have received the 401, if any
 * @returns true when the resource metadata URL was copied over
 */
export function adoptProbeAuthDiscovery(transport: Transport, probeTransport: Transport | null): boolean {
  if (!probeTransport) return false
  const probed = probeTransport as { _resourceMetadataUrl?: URL; _scope?: string }
  const main = transport as { _resourceMetadataUrl?: URL; _scope?: string }
  if (!probed._resourceMetadataUrl) return false
  // The scope is adopted on its own: the main transport may already hold the URL from
  // seedAuthDiscovery, which knows nothing about the scope of this particular 401.
  if (probed._scope && !main._scope) main._scope = probed._scope
  if (main._resourceMetadataUrl) return false
  main._resourceMetadataUrl = probed._resourceMetadataUrl
  return true
}

/**
 * Gives a new transport the protected resource metadata URL found at startup.
 *
 * The SDK transports learn that URL only from the WWW-Authenticate header of a 401 on a POST.
 * A session that starts with valid tokens never sees one, and when the access token later
 * expires on the listening GET stream the SDK runs its auth flow without the URL: it looks
 * for the metadata on the resource host's standard well-known paths, and on a host that does
 * not serve them there it takes the resource host itself for the authorization server. The
 * silent refresh then goes to `<resource-host>/token` and fails, and the user is sent to
 * `<resource-host>/authorize`, which does not exist.
 *
 * Reaches into the SDK transports' private `_resourceMetadataUrl` field, like
 * adoptProbeAuthDiscovery above.
 *
 * @param transport The transport about to be connected
 * @param resourceMetadataUrl The URL the metadata was served from at startup, if any
 * @returns true when the transport was given the URL
 */
export function seedAuthDiscovery(transport: Transport, resourceMetadataUrl: string | undefined): boolean {
  const main = transport as { _resourceMetadataUrl?: URL }
  if (!resourceMetadataUrl || main._resourceMetadataUrl) return false
  try {
    main._resourceMetadataUrl = new URL(resourceMetadataUrl)
  } catch {
    return false
  }
  return true
}

/**
 * Creates and connects to a remote server with OAuth authentication
 * @param client The client to connect with
 * @param serverUrl The URL of the remote server
 * @param authProvider The OAuth client provider
 * @param headers Additional headers to send with the request
 * @param authInitializer Function to initialize authentication when needed
 * @param transportStrategy Strategy for selecting transport type ('sse-only', 'http-only', 'sse-first', 'http-first')
 * @param recursionReasons Set of reasons for recursive calls (internal use)
 * @returns The connected transport
 */
export async function connectToRemoteServer(
  client: Client | null,
  serverUrl: string,
  authProvider: OAuthClientProvider,
  headers: Record<string, string>,
  authInitializer: AuthInitializer,
  transportStrategy: TransportStrategy = 'http-first',
  recursionReasons: Set<string> = new Set(),
): Promise<Transport> {
  log(`[${pid}] Connecting to remote server: ${serverUrl}`)
  const url = new URL(serverUrl)

  // Create transport with eventSourceInit to pass Authorization header if present
  const eventSourceInit = {
    fetch: (url: string | URL, init?: RequestInit) => {
      return Promise.resolve(authProvider?.tokens?.()).then((tokens) =>
        fetch(url, {
          ...init,
          headers: {
            ...(init?.headers instanceof Headers
              ? Object.fromEntries(init?.headers.entries())
              : (init?.headers as Record<string, string>) || {}),
            ...headers,
            ...(tokens?.access_token ? { Authorization: `Bearer ${tokens.access_token}` } : {}),
            Accept: 'text/event-stream',
          } as Record<string, string>,
        }),
      )
    },
  }

  log(`Using transport strategy: ${transportStrategy}`)
  // Determine if we should attempt to fallback on error
  // Choose transport based on user strategy and recursion history
  const shouldAttemptFallback = transportStrategy === 'http-first' || transportStrategy === 'sse-first'

  // Create transport instance based on the strategy
  const sseTransport = transportStrategy === 'sse-only' || transportStrategy === 'sse-first'
  const transport = sseTransport
    ? new SSEClientTransport(url, {
        authProvider,
        requestInit: { headers },
        eventSourceInit,
      })
    : new StreamableHTTPClientTransport(url, {
        authProvider,
        requestInit: { headers },
      })

  if (seedAuthDiscovery(transport, (authProvider as { resourceMetadataUrl?: string }).resourceMetadataUrl)) {
    debugLog('Gave the transport the resource metadata URL found at startup')
  }

  // In the null-client path the 401 (and its WWW-Authenticate resource_metadata URL) lands on the
  // one-off probe transport, not `transport` — finishAuth on `transport` would then re-discover from
  // scratch and can end up exchanging the code against the resource host instead of the real AS.
  let probeTransport: StreamableHTTPClientTransport | null = null

  try {
    debugLog('Attempting to connect to remote server', { sseTransport })

    if (client) {
      debugLog('Connecting client to transport')
      await client.connect(transport)
    } else {
      debugLog('Starting transport directly')
      await transport.start()
      if (!sseTransport) {
        // Extremely hacky, but we didn't actually send a request when calling transport.start() above, so we don't
        // know if we're even talking to an HTTP server. But if we forced that now we'd get an error later saying that
        // the client is already connected. So let's just create a one-off client to make a single request and figure
        // out if we're actually talking to an HTTP server or not.
        debugLog('Creating test transport for HTTP-only connection test')
        probeTransport = new StreamableHTTPClientTransport(url, { authProvider, requestInit: { headers } })
        seedAuthDiscovery(probeTransport, (authProvider as { resourceMetadataUrl?: string }).resourceMetadataUrl)
        const testClient = new Client({ name: 'mcp-remote-fallback-test', version: '0.0.0' }, { capabilities: {} })
        await testClient.connect(probeTransport)
        // The probe has done its job. Left open, it keeps a listening GET stream of its own for
        // the life of the proxy, and when the access token expires that forgotten stream runs
        // its own auth flow next to the main transport's: a second refresh racing the first,
        // and a browser prompt nobody is waiting for.
        await testClient.close().catch(() => {})
      }
    }
    log(`Connected to remote server using ${transport.constructor.name}`)

    return transport
  } catch (error: any) {
    // Check if it's a protocol error and we should attempt fallback
    // StreamableHTTPError has a `code` property with the HTTP status code
    const isStreamableHTTPError = error instanceof StreamableHTTPError
    const httpStatusCode = isStreamableHTTPError ? error.code : null
    const shouldFallbackOnError =
      shouldAttemptFallback &&
      error instanceof Error &&
      (httpStatusCode === 404 ||
        httpStatusCode === 405 ||
        error.message.includes('405') ||
        error.message.includes('Method Not Allowed') ||
        error.message.includes('404') ||
        error.message.includes('Not Found'))

    if (shouldFallbackOnError) {
      log(`Received error (status ${httpStatusCode ?? 'unknown'}): ${error.message}`)

      // If we've already tried falling back once, throw an error
      if (recursionReasons.has(REASON_TRANSPORT_FALLBACK)) {
        const errorMessage = `Already attempted transport fallback. Giving up.`
        log(errorMessage)
        throw new Error(errorMessage)
      }

      log(`Recursively reconnecting for reason: ${REASON_TRANSPORT_FALLBACK}`)

      // Add to recursion reasons set
      recursionReasons.add(REASON_TRANSPORT_FALLBACK)

      // Recursively call connectToRemoteServer with the updated recursion tracking
      return connectToRemoteServer(
        client,
        serverUrl,
        authProvider,
        headers,
        authInitializer,
        sseTransport ? 'http-only' : 'sse-only',
        recursionReasons,
      )
    } else if (error instanceof UnauthorizedError || (error instanceof Error && error.message.includes('Unauthorized'))) {
      log('Authentication required. Initializing auth...')
      debugLog('Authentication error detected', {
        errorCode: error instanceof OAuthError ? error.errorCode : undefined,
        errorMessage: error.message,
        stack: error.stack,
      })

      // Initialize authentication on-demand
      debugLog('Calling authInitializer to start auth flow')
      const { waitForAuthCode, skipBrowserAuth } = await authInitializer()

      if (skipBrowserAuth) {
        log('Authentication required but skipping browser auth - using shared auth')
      } else {
        log('Authentication required. Waiting for authorization...')
      }

      // Wait for the authorization code from the callback
      debugLog('Waiting for auth code from callback server')
      const code = await waitForAuthCode()
      debugLog('Received auth code from callback server')

      try {
        log('Completing authorization...')
        if (adoptProbeAuthDiscovery(transport, probeTransport)) {
          debugLog('Copied resource metadata URL from probe transport for finishAuth')
        }
        await transport.finishAuth(code)
        debugLog('Authorization completed successfully')

        if (recursionReasons.has(REASON_AUTH_NEEDED)) {
          const errorMessage = `Already attempted reconnection for reason: ${REASON_AUTH_NEEDED}. Giving up.`
          log(errorMessage)
          debugLog('Already attempted auth reconnection, giving up', {
            recursionReasons: Array.from(recursionReasons),
          })
          throw new Error(errorMessage)
        }

        // Track this reason for recursion
        recursionReasons.add(REASON_AUTH_NEEDED)
        log(`Recursively reconnecting for reason: ${REASON_AUTH_NEEDED}`)
        debugLog('Recursively reconnecting after auth', { recursionReasons: Array.from(recursionReasons) })

        // Recursively call connectToRemoteServer with the updated recursion tracking
        return connectToRemoteServer(client, serverUrl, authProvider, headers, authInitializer, transportStrategy, recursionReasons)
      } catch (authError: any) {
        log('Authorization error:', authError)
        debugLog('Authorization error during finishAuth', {
          errorMessage: authError.message,
          stack: authError.stack,
        })
        throw authError
      }
    } else {
      log('Connection error:', error)
      debugLog('Connection error', {
        errorMessage: error.message,
        stack: error.stack,
        transportType: transport.constructor.name,
      })
      throw error
    }
  }
}

/**
 * Sets up an Express server to handle OAuth callbacks
 * @param options The server options
 * @returns An object with the server, authCode, and waitForAuthCode function
 */
export function setupOAuthCallbackServerWithLongPoll(options: OAuthCallbackServerOptions) {
  let authCode: string | null = null
  const app = express()

  // Create a promise to track when auth is completed
  let authCompletedResolve: (code: string) => void
  const authCompletedPromise = new Promise<string>((resolve) => {
    authCompletedResolve = resolve
  })

  // Long-polling endpoint
  app.get('/wait-for-auth', (req, res) => {
    if (authCode) {
      // Auth already completed - just return 200 without the actual code
      // Secondary instances will read tokens from disk
      log('Auth already completed, returning 200')
      res.status(200).send('Authentication completed')
      return
    }

    if (req.query.poll === 'false') {
      log('Client requested no long poll, responding with 202')
      res.status(202).send('Authentication in progress')
      return
    }

    // Long poll - wait for up to 30 seconds
    const longPollTimeout = setTimeout(() => {
      log('Long poll timeout reached, responding with 202')
      res.status(202).send('Authentication in progress')
    }, options.authTimeoutMs || 30000)

    // If auth completes while we're waiting, send the response immediately
    authCompletedPromise
      .then(() => {
        clearTimeout(longPollTimeout)
        if (!res.headersSent) {
          log('Auth completed during long poll, responding with 200')
          res.status(200).send('Authentication completed')
        }
      })
      .catch(() => {
        clearTimeout(longPollTimeout)
        if (!res.headersSent) {
          log('Auth failed during long poll, responding with 500')
          res.status(500).send('Authentication failed')
        }
      })
  })

  // OAuth callback endpoint
  app.get(options.path, (req, res) => {
    const code = req.query.code as string | undefined
    if (!code) {
      res.status(400).send('Error: No authorization code received')
      return
    }

    authCode = code
    log('Auth code received, resolving promise')
    authCompletedResolve(code)

    res.send(`
      Authorization successful!
      You may close this window and return to the CLI.
      <script>
        // If this is a non-interactive session (no manual approval step was required) then
        // this should automatically close the window. If not, this will have no effect and
        // the user will see the message above.
        window.close();
      </script>
    `)

    // Notify main flow that auth code is available
    options.events.emit('auth-code-received', code)
  })

  // Serve the OAuth Client ID Metadata Document (when enabled): the
  // authorization server fetches this URL at authorization time to discover
  // the client's redirect URIs, in place of dynamic client registration.
  if (options.clientIdMetadata) {
    const { path: metadataPath, document } = options.clientIdMetadata
    app.get(metadataPath, (_req, res) => {
      res.type('application/json').send(JSON.stringify(document))
    })
  }

  const server = app.listen(options.port, '127.0.0.1', () => {
    log(`OAuth callback server running at http://127.0.0.1:${options.port}`)
  })

  const waitForAuthCode = (): Promise<string> => {
    return new Promise((resolve) => {
      if (authCode) {
        resolve(authCode)
        return
      }

      options.events.once('auth-code-received', (code) => {
        resolve(code)
      })
    })
  }

  return { server, authCode, waitForAuthCode, authCompletedPromise }
}

/**
 * Sets up an Express server to handle OAuth callbacks
 * @param options The server options
 * @returns An object with the server, authCode, and waitForAuthCode function
 */
export function setupOAuthCallbackServer(options: OAuthCallbackServerOptions) {
  const { server, authCode, waitForAuthCode } = setupOAuthCallbackServerWithLongPoll(options)
  return { server, authCode, waitForAuthCode }
}

async function findExistingClientPort(serverUrlHash: string): Promise<number | undefined> {
  const clientInfo = await readJsonFile<OAuthClientInformationFull>(serverUrlHash, 'client_info.json', OAuthClientInformationFullSchema)
  if (!clientInfo) {
    return undefined
  }

  // Prefer a localhost URI (typical setup); otherwise accept any URI that
  // carries an explicit port (relevant when --host points at a reverse proxy).
  const parsedUris: URL[] = []
  for (const uri of clientInfo.redirect_uris) {
    try {
      parsedUris.push(new URL(uri))
    } catch {
      // ignore unparseable URIs
    }
  }

  const match =
    parsedUris.find(({ hostname }) => hostname === 'localhost' || hostname === '127.0.0.1') ?? parsedUris.find(({ port }) => port !== '')

  if (!match || !match.port) {
    return undefined
  }

  return parseInt(match.port)
}

function calculateDefaultPort(serverUrlHash: string): number {
  // Convert the first 4 bytes of the serverUrlHash into a port offset
  const offset = parseInt(serverUrlHash.substring(0, 4), 16)
  // Pick a consistent but random-seeming port from 3335 to 49151
  return 3335 + (offset % 45816)
}

/**
 * Finds an available port on the local machine
 * @param preferredPort Optional preferred port to try first
 * @returns A promise that resolves to an available port number
 */
export async function findAvailablePort(preferredPort?: number): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer()

    server.on('error', (err: NodeJS.ErrnoException) => {
      if (err.code === 'EADDRINUSE') {
        // If preferred port is in use, get a random port
        server.listen(0)
      } else {
        reject(err)
      }
    })

    server.on('listening', () => {
      const { port } = server.address() as net.AddressInfo
      server.close(() => {
        resolve(port)
      })
    })

    // Try preferred port first, or get a random port
    server.listen(preferredPort || 0)
  })
}

/**
 * Parses command line arguments for MCP clients and proxies
 * @param args Command line arguments
 * @param usage Usage message to show on error
 * @returns A promise that resolves to an object with the parsed serverUrl, listen port,
 *   advertised callback port, callback path, and other configuration values.
 */
export async function parseCommandLineArgs(args: string[], usage: string) {
  // Process headers
  const headers: Record<string, string> = {}
  let i = 0
  while (i < args.length) {
    if (args[i] === '--header' && i < args.length - 1) {
      const value = args[i + 1]
      const match = value.match(/^([A-Za-z0-9_-]+):\s*(.*)$/)
      if (match) {
        headers[match[1]] = match[2]
      } else {
        log(`Warning: ignoring invalid header argument: ${value}`)
      }
      args.splice(i, 2)
      // Do not increment i, as the array has shifted
      continue
    }
    i++
  }

  const serverUrl = args[0]
  // The positional listen port must look like a port number; otherwise treat it
  // as a different argument (e.g., a flag) and ignore.
  const positionalPortParsed = args[1] ? parseInt(args[1], 10) : NaN
  const specifiedPort = !isNaN(positionalPortParsed) && positionalPortParsed > 0 ? positionalPortParsed : undefined
  const allowHttp = args.includes('--allow-http')

  // Parse --callback-port: port advertised in the OAuth redirect URI.
  // Defaults to the listen port; differs when behind a reverse proxy.
  let specifiedCallbackPort: number | undefined
  const callbackPortIndex = args.indexOf('--callback-port')
  if (callbackPortIndex !== -1 && callbackPortIndex < args.length - 1) {
    const parsed = parseInt(args[callbackPortIndex + 1], 10)
    if (!isNaN(parsed) && parsed > 0) {
      specifiedCallbackPort = parsed
    } else {
      log(`Warning: Ignoring invalid --callback-port value: ${args[callbackPortIndex + 1]}. Must be a positive number.`)
    }
  }

  // Parse --pre-listen-hook and --post-auth-hook: shell commands invoked around the
  // OAuth callback listener lifecycle. Useful for adding/removing a transient
  // reverse-proxy rule that forwards the callback URL to the local listener.
  let preListenHook: string | undefined
  const preListenHookIndex = args.indexOf('--pre-listen-hook')
  if (preListenHookIndex !== -1 && preListenHookIndex < args.length - 1) {
    preListenHook = args[preListenHookIndex + 1]
    log(`Using pre-listen hook: ${preListenHook}`)
  }

  let postAuthHook: string | undefined
  const postAuthHookIndex = args.indexOf('--post-auth-hook')
  if (postAuthHookIndex !== -1 && postAuthHookIndex < args.length - 1) {
    postAuthHook = args[postAuthHookIndex + 1]
    log(`Using post-auth hook: ${postAuthHook}`)
  }

  // Parse --callback-scheme: scheme advertised in the OAuth redirect URI.
  // Defaults to http; set to https when behind an HTTPS-terminating reverse proxy.
  let callbackScheme: 'http' | 'https' = 'http'
  const callbackSchemeIndex = args.indexOf('--callback-scheme')
  if (callbackSchemeIndex !== -1 && callbackSchemeIndex < args.length - 1) {
    const value = args[callbackSchemeIndex + 1]
    if (value === 'http' || value === 'https') {
      callbackScheme = value
      log(`Using callback scheme: ${callbackScheme}`)
    } else {
      log(`Warning: Ignoring invalid --callback-scheme value: ${value}. Must be 'http' or 'https'.`)
    }
  }

  // Parse --callback-path-prefix: prefix prepended to /oauth/callback for both
  // the local listener path and the advertised redirect URI path.
  let callbackPathPrefix = ''
  const callbackPathPrefixIndex = args.indexOf('--callback-path-prefix')
  if (callbackPathPrefixIndex !== -1 && callbackPathPrefixIndex < args.length - 1) {
    const raw = args[callbackPathPrefixIndex + 1]
    // Strip leading/trailing slashes, then re-add a single leading slash if non-empty.
    const trimmed = raw.replace(/^\/+|\/+$/g, '')
    callbackPathPrefix = trimmed ? `/${trimmed}` : ''
    if (callbackPathPrefix) {
      log(`Using callback path prefix: ${callbackPathPrefix}`)
    }
  }
  const callbackPath = `${callbackPathPrefix}/oauth/callback`

  // --client-id-metadata-document: host an OAuth Client ID Metadata Document
  // (draft-ietf-oauth-client-id-metadata-document) on the callback listener
  // and use its public URL as the client_id. For authorization servers that
  // restrict dynamic client registration but advertise
  // `client_id_metadata_document_supported: true` — they fetch the document at
  // authorization time and auto-register the client from it.
  const clientIdMetadataPath = args.includes('--client-id-metadata-document') ? `${callbackPathPrefix}/client-id-metadata.json` : undefined
  if (clientIdMetadataPath) {
    log(`Hosting client-id metadata document at: ${clientIdMetadataPath}`)
  }

  // Check for debug flag
  const debug = args.includes('--debug')
  if (debug) {
    DEBUG = true
    log('Debug mode enabled - detailed logs will be written to ~/.mcp-auth/')
  }

  // Check for silent flag
  const silent = args.includes('--silent')
  if (silent) {
    SILENT = true
    log('Silent mode enabled - stderr output will be suppressed, except when --debug is also enabled')
  }

  const enableProxy = args.includes('--enable-proxy')
  if (enableProxy) {
    // Use env proxy
    setGlobalDispatcher(new EnvHttpProxyAgent())
    log('HTTP proxy support enabled - using system HTTP_PROXY/HTTPS_PROXY environment variables')
  }

  // Parse transport strategy
  let transportStrategy: TransportStrategy = 'http-first' // Default
  const transportIndex = args.indexOf('--transport')
  if (transportIndex !== -1 && transportIndex < args.length - 1) {
    const strategy = args[transportIndex + 1]
    if (strategy === 'sse-only' || strategy === 'http-only' || strategy === 'sse-first' || strategy === 'http-first') {
      transportStrategy = strategy as TransportStrategy
      log(`Using transport strategy: ${transportStrategy}`)
    } else {
      log(`Warning: Ignoring invalid transport strategy: ${strategy}. Valid values are: sse-only, http-only, sse-first, http-first`)
    }
  }

  // Parse host
  let host = 'localhost' // Default
  const hostIndex = args.indexOf('--host')
  if (hostIndex !== -1 && hostIndex < args.length - 1) {
    host = args[hostIndex + 1]
    log(`Using callback hostname: ${host}`)
  }

  let staticOAuthClientMetadata: StaticOAuthClientMetadata = null
  const staticOAuthClientMetadataIndex = args.indexOf('--static-oauth-client-metadata')
  if (staticOAuthClientMetadataIndex !== -1 && staticOAuthClientMetadataIndex < args.length - 1) {
    const staticOAuthClientMetadataArg = args[staticOAuthClientMetadataIndex + 1]
    if (staticOAuthClientMetadataArg.startsWith('@')) {
      const filePath = staticOAuthClientMetadataArg.slice(1)
      staticOAuthClientMetadata = JSON.parse(await readFile(filePath, 'utf8'))
      log(`Using static OAuth client metadata from file: ${filePath}`)
    } else {
      staticOAuthClientMetadata = JSON.parse(staticOAuthClientMetadataArg)
      log(`Using static OAuth client metadata from string`)
    }
  }

  // parse static OAuth client information, if provided
  // defaults to OAuth dynamic client registration
  let staticOAuthClientInfo: StaticOAuthClientInformationFull = null
  const staticOAuthClientInfoIndex = args.indexOf('--static-oauth-client-info')
  if (staticOAuthClientInfoIndex !== -1 && staticOAuthClientInfoIndex < args.length - 1) {
    const staticOAuthClientInfoArg = args[staticOAuthClientInfoIndex + 1]
    if (staticOAuthClientInfoArg.startsWith('@')) {
      const filePath = staticOAuthClientInfoArg.slice(1)
      staticOAuthClientInfo = JSON.parse(await readFile(filePath, 'utf8'))
      log(`Using static OAuth client information from file: ${filePath}`)
    } else {
      staticOAuthClientInfo = JSON.parse(staticOAuthClientInfoArg)
      log(`Using static OAuth client information from string`)
    }
  }

  // Parse resource to authorize
  let authorizeResource = '' // Default
  const resourceIndex = args.indexOf('--resource')
  if (resourceIndex !== -1 && resourceIndex < args.length - 1) {
    authorizeResource = args[resourceIndex + 1]
    log(`Using authorize resource: ${authorizeResource}`)
  }

  // Parse ignored tools
  const ignoredTools: string[] = []
  let j = 0
  while (j < args.length) {
    if (args[j] === '--ignore-tool' && j < args.length - 1) {
      const toolName = args[j + 1]
      ignoredTools.push(toolName)
      log(`Ignoring tool: ${toolName}`)
      args.splice(j, 2)
      // Do not increment j, as the array has shifted
      continue
    }
    j++
  }

  // Parse auth timeout
  let authTimeoutMs = 30000 // Default 30 seconds
  const authTimeoutIndex = args.indexOf('--auth-timeout')
  if (authTimeoutIndex !== -1 && authTimeoutIndex < args.length - 1) {
    const timeoutSeconds = parseInt(args[authTimeoutIndex + 1], 10)
    if (!isNaN(timeoutSeconds) && timeoutSeconds > 0) {
      authTimeoutMs = timeoutSeconds * 1000
      log(`Using auth callback timeout: ${timeoutSeconds} seconds`)
    } else {
      log(`Warning: Ignoring invalid auth timeout value: ${args[authTimeoutIndex + 1]}. Must be a positive number.`)
    }
  }

  // Parse heartbeat interval. mcp-remote sends a JSON-RPC `ping` to the remote
  // server at this interval, which keeps idle SSE streams alive through CDNs
  // and reverse proxies that close idle connections, and surfaces dead
  // connections faster than waiting for the next user-triggered request.
  // Defaults to 30 seconds; pass `--heartbeat-interval 0` to disable.
  let heartbeatIntervalMs = 30_000
  const heartbeatIndex = args.indexOf('--heartbeat-interval')
  if (heartbeatIndex !== -1 && heartbeatIndex < args.length - 1) {
    const seconds = parseInt(args[heartbeatIndex + 1], 10)
    if (!isNaN(seconds) && seconds > 0) {
      heartbeatIntervalMs = seconds * 1000
      log(`Using heartbeat interval: ${seconds} seconds`)
    } else if (!isNaN(seconds) && seconds === 0) {
      // Explicit opt-out — silenced so it doesn't look like an error.
      heartbeatIntervalMs = 0
      log('Heartbeat disabled (--heartbeat-interval 0)')
    } else {
      log(`Warning: Ignoring invalid --heartbeat-interval value: ${args[heartbeatIndex + 1]}. Must be a non-negative integer.`)
    }
  }

  if (!serverUrl) {
    log(usage)
    process.exit(1)
  }

  const url = new URL(serverUrl)
  const isLocalhost = (url.hostname === 'localhost' || url.hostname === '127.0.0.1') && url.protocol === 'http:'

  if (!(url.protocol == 'https:' || isLocalhost || allowHttp)) {
    log('Error: Non-HTTPS URLs are only allowed for localhost or when --allow-http flag is provided')
    log(usage)
    process.exit(1)
  }
  // Calculate hash with all parsed parameters for cache isolation
  const serverUrlHash = getServerUrlHash(serverUrl, authorizeResource, headers)

  // Set server hash globally for debug logging
  global.currentServerUrlHash = serverUrlHash

  debugLog(`Starting mcp-remote with server URL: ${serverUrl}`)

  const defaultPort = calculateDefaultPort(serverUrlHash)

  // The positional arg is the local listen port. The --callback-port flag, when
  // provided, is the port advertised in the OAuth redirect URI (used when a reverse
  // proxy fronts the local listener on a different port).
  const [existingClientPort, availablePort] = await Promise.all([findExistingClientPort(serverUrlHash), findAvailablePort(defaultPort)])
  let port: number
  let callbackPort: number

  if (specifiedCallbackPort) {
    // Decouple advertised port from listen port.
    callbackPort = specifiedCallbackPort
    port = specifiedPort ?? availablePort
    log(`Using specified callback (advertised) port: ${callbackPort}`)
    log(`Using listen port: ${port}`)
  } else if (specifiedPort) {
    // Single positional port - listen and advertised are the same.
    port = specifiedPort
    callbackPort = specifiedPort
    log(`Using specified callback port: ${specifiedPort}`)
  } else if (existingClientPort) {
    // Reuse the existing registration's port to avoid re-registering.
    port = existingClientPort
    callbackPort = existingClientPort
    log(`Using existing client port: ${existingClientPort}`)
  } else {
    port = availablePort
    callbackPort = availablePort
    log(`Using automatically selected callback port: ${availablePort}`)
  }

  // If the advertised port no longer matches the previously-registered redirect URI,
  // delete the stored client info so we re-register with the new URI.
  if (existingClientPort && callbackPort !== existingClientPort) {
    log(
      `Warning! Advertised callback port of ${callbackPort} conflicts with existing client registration port ${existingClientPort}. Deleting existing client data to force reregistration.`,
    )
    await rm(getConfigFilePath(serverUrlHash, 'client_info.json'))
  }

  if (Object.keys(headers).length > 0) {
    log(`Using custom headers: ${JSON.stringify(headers)}`)
  }
  // Replace environment variables in headers
  // example `Authorization: Bearer ${TOKEN}` will read process.env.TOKEN
  for (const [key, value] of Object.entries(headers)) {
    headers[key] = value.replace(/\$\{([^}]+)}/g, (match, envVarName) => {
      const envVarValue = process.env[envVarName]

      if (envVarValue !== undefined) {
        log(`Replacing ${match} with environment value in header '${key}'`)
        return envVarValue
      } else {
        log(`Warning: Environment variable '${envVarName}' not found for header '${key}'.`)
        return ''
      }
    })
  }

  return {
    serverUrl,
    port,
    callbackPort,
    callbackPath,
    callbackScheme,
    headers,
    transportStrategy,
    host,
    debug,
    staticOAuthClientMetadata,
    staticOAuthClientInfo,
    authorizeResource,
    ignoredTools,
    authTimeoutMs,
    serverUrlHash,
    preListenHook,
    postAuthHook,
    heartbeatIntervalMs,
    clientIdMetadataPath,
  }
}

/**
 * Sets up signal handlers for graceful shutdown
 * @param cleanup Cleanup function to run on shutdown
 */
export function setupSignalHandlers(cleanup: () => Promise<void>) {
  process.on('SIGINT', async () => {
    log('\nShutting down...')
    await cleanup()
    process.exit(0)
  })

  // Keep the process alive
  process.stdin.resume()
  process.stdin.on('end', async () => {
    log('\nShutting down...')
    await cleanup()
    process.exit(0)
  })
}

/**
 * Generates a hash for the server URL configuration
 * Includes resource and headers to isolate OAuth sessions per unique
 * server configuration (fixes #25: multi-instance support)
 * @param serverUrl The server URL
 * @param authorizeResource Optional resource parameter for OAuth
 * @param headers Optional custom headers
 * @returns MD5 hash of the configuration
 */
export function getServerUrlHash(serverUrl: string, authorizeResource?: string, headers?: Record<string, string>): string {
  // Include resource and headers in hash to isolate OAuth sessions
  // per unique server configuration (fixes #25)
  const parts = [serverUrl]
  if (authorizeResource) parts.push(authorizeResource)
  if (headers && Object.keys(headers).length > 0) {
    const sortedKeys = Object.keys(headers).sort()
    parts.push(JSON.stringify(headers, sortedKeys))
  }
  return crypto.createHash('md5').update(parts.join('|')).digest('hex')
}

/**
 * Converts a glob pattern to a regular expression
 * @param pattern The glob pattern (e.g., "create*", "*account")
 * @returns The corresponding regular expression
 */
function patternToRegex(pattern: string): RegExp {
  // Split by asterisks, escape each part, then join with .*
  const parts = pattern.split('*')
  const escapedParts = parts.map((part) => part.replace(/\W/g, '\\$&'))
  const regexPattern = escapedParts.join('.*')
  // Match the entire string from start to end, case-insensitive
  return new RegExp(`^${regexPattern}$`, 'i')
}

/**
 * Determines if a tool name should be ignored based on ignore patterns
 * @param ignorePatterns Array of patterns to ignore (supports wildcards with *)
 * @param toolName The name of the tool to check
 * @returns false if the tool should be ignored (matches a pattern), true if it should be included
 */
export function shouldIncludeTool(ignorePatterns: string[], toolName: string): boolean {
  // If no patterns are provided, include all tools
  if (!ignorePatterns || ignorePatterns.length === 0) {
    return true
  }

  // Check if the tool name matches any ignore pattern
  for (const pattern of ignorePatterns) {
    const regex = patternToRegex(pattern)
    if (regex.test(toolName)) {
      return false // Tool matches an ignore pattern, so exclude it
    }
  }

  return true // Tool doesn't match any ignore pattern, so include it
}
