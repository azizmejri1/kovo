import type { Grant } from '../transport/broker.ts'
import {
  buildChromiumLaunchArgs,
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from './launch.ts'
import type { ChromiumPlaywrightLauncher, PlaywrightChromiumLaunchOptions } from './launch.ts'
import { evaluateBrowserScopeRequest, isRouteDenylisted } from '../../core/scope/policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import type {
  ChromiumLaunchOptions,
  AssetOriginScope,
  PlaywrightContext,
  PlaywrightBrowserLike,
} from './scoped-browser-types.ts'
import { isAssetOriginAllowed } from './scoped-browser-request-policy.ts'

/**
 * Sandboxing is on by default. Delegates to the single authoritative Chromium arg builder
 * in `src/server/chromium-launch.ts`.
 */
export function chromiumLaunchArgs(options: ChromiumLaunchOptions = {}): string[] {
  return buildChromiumLaunchArgs({ insecureNoSandbox: options.insecureNoSandbox })
}

/**
 * Build the authoritative Playwright `chromium.launch(...)` options for `ScopedBrowser`.
 * Explicitly sets `chromiumSandbox: true` by default because Playwright silently appends
 * `--no-sandbox` whenever `chromiumSandbox !== true`.
 */
export function buildChromiumLaunchOptions(
  options: ChromiumLaunchOptions & { env?: NodeJS.ProcessEnv | undefined } = {},
): PlaywrightChromiumLaunchOptions {
  const base = buildPlaywrightChromiumLaunchOptions({
    insecureNoSandbox: options.insecureNoSandbox,
    env: options.env,
  })
  return {
    ...base,
    args: chromiumLaunchArgs({ insecureNoSandbox: !base.chromiumSandbox }),
  }
}

/**
 * Fail-closed fallback when the Playwright version has no `routeWebSocket`: the page loses the
 * socket constructors entirely instead of being allowed to open an unchecked connection.
 */
export const browserSocketDenyScript = `(() => {
  const deny = function () { throw new Error('WebSocket/WebTransport are disabled inside Kovo browser sessions.'); };
  for (const name of ['WebSocket', 'WebTransport', 'RTCPeerConnection', 'webkitRTCPeerConnection', 'RTCDataChannel']) {
    try { Object.defineProperty(window, name, { configurable: false, writable: false, value: deny }); } catch {}
  }
})();`

/**
 * Determine whether a CONNECT / WebSocket port is allowed for the active grant and scope policy.
 * Enforces explicit `grant.allowedPorts`, `scopePolicy` origin ports, and fails closed on
 * non-443 ports outside local-lab unless explicitly allowlisted by `canRead` or `assetScope`.
 */
export function isBrowserConnectPortAllowed(params: {
  port: number
  hostname: string
  grant: Pick<Grant, 'canRead' | 'allowedPorts' | 'scopePolicy'>
  allowLocalLab: boolean
  assetScope?: AssetOriginScope | undefined
}): boolean {
  const { port, hostname, grant, allowLocalLab, assetScope } = params
  if (!Number.isInteger(port) || port < 1 || port > 65_535) return false
  if (grant.allowedPorts && grant.allowedPorts.length > 0) {
    return grant.allowedPorts.includes(port)
  }
  const bareHost = hostname
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
  const formattedHost = bareHost.includes(':') ? `[${bareHost}]` : bareHost
  const httpsOrigin = port === 443 ? `https://${formattedHost}` : `https://${formattedHost}:${port}`
  const httpOrigin = port === 80 ? `http://${formattedHost}` : `http://${formattedHost}:${port}`
  if (grant.scopePolicy) {
    const checkScope = (o: string): boolean =>
      evaluateBrowserScopeRequest(grant.scopePolicy!, {
        origin: o,
        method: 'GET',
        pathAndQuery: '/',
        redirectHop: true,
      }).allowed
    if (checkScope(httpsOrigin)) return true
    if (allowLocalLab && checkScope(httpOrigin)) return true
    return false
  }
  if (grant.canRead(httpsOrigin) || isAssetOriginAllowed(httpsOrigin, assetScope)) return true
  if (allowLocalLab && (grant.canRead(httpOrigin) || isAssetOriginAllowed(httpOrigin, assetScope)))
    return true
  return false
}

/**
 * HTTP interception does not cover WebSocket upgrades. Route every socket through an explicit
 * scope check (including `allowConnectPort` / `allowedPorts` and `scopePolicy`) and only call
 * `connectToServer()` for in-scope wss/ws origins. When the Playwright version has no
 * `routeWebSocket`, the guard fails closed (page-level deny script) instead of allowing upgrades.
 */
export async function installWebSocketGuard(
  context: Pick<PlaywrightContext, 'routeWebSocket'> &
    Partial<Pick<PlaywrightContext, 'addInitScript'>>,
  options: {
    canRead: (origin: string) => boolean
    allowLocalLab: boolean | (() => boolean)
    scopePolicy: ScopePolicy | (() => ScopePolicy | undefined) | undefined
    allowedPorts?: readonly number[] | (() => readonly number[] | undefined) | undefined
    allowConnectPort?: (port: number, hostname: string) => boolean
    audit?: (decision: 'denied', origin: string) => void
  },
): Promise<void> {
  if (typeof context.routeWebSocket !== 'function') {
    // Fail closed: without socket interception an unchecked ws/wss upgrade is possible. Remove
    // the constructors from the page; if even that is impossible, refuse the session.
    if (typeof context.addInitScript === 'function') {
      await context.addInitScript(browserSocketDenyScript)
      return
    }
    throw new Error('WebSocket interception is unavailable; refusing a browser session without it.')
  }
  await context.routeWebSocket('**/*', async ws => {
    let origin: string
    let parsedUrl: URL
    let port: number
    const allowLocalLab =
      typeof options.allowLocalLab === 'function' ? options.allowLocalLab() : options.allowLocalLab
    try {
      parsedUrl = new URL(ws.url())
      const secure = parsedUrl.protocol === 'wss:'
      if (!secure && !(allowLocalLab && parsedUrl.protocol === 'ws:')) {
        options.audit?.('denied', parsedUrl.origin)
        await ws.close({ code: 1008, reason: 'Blocked by Kovo scope.' })
        return
      }
      port = parsedUrl.port ? Number(parsedUrl.port) : secure ? 443 : 80
      origin = `${secure ? 'https:' : 'http:'}//${parsedUrl.host}`
    } catch {
      await ws.close({ code: 1008, reason: 'Blocked by Kovo scope.' })
      return
    }
    const allowedPorts =
      typeof options.allowedPorts === 'function' ? options.allowedPorts() : options.allowedPorts
    if (allowedPorts && allowedPorts.length > 0 && !allowedPorts.includes(port)) {
      options.audit?.('denied', origin)
      await ws.close({ code: 1008, reason: 'Blocked by Kovo scope.' })
      return
    }
    if (options.allowConnectPort && !options.allowConnectPort(port, parsedUrl.hostname)) {
      options.audit?.('denied', origin)
      await ws.close({ code: 1008, reason: 'Blocked by Kovo scope.' })
      return
    }
    const scopePolicy =
      typeof options.scopePolicy === 'function' ? options.scopePolicy() : options.scopePolicy
    if (scopePolicy) {
      const wsPath = `${parsedUrl.pathname}${parsedUrl.search}`
      const decision = evaluateBrowserScopeRequest(scopePolicy, {
        origin,
        method: 'GET',
        pathAndQuery: wsPath,
        redirectHop: false,
      })
      // WebSocket upgrades are bidirectional active channels: permit only `target` origins
      // and never allow upgrades to `asset`/`auth` origins or denylisted routes.
      if (
        !decision.allowed ||
        decision.role !== 'target' ||
        isRouteDenylisted(scopePolicy, wsPath)
      ) {
        options.audit?.('denied', origin)
        await ws.close({ code: 1008, reason: 'Blocked by Kovo scope.' })
        return
      }
    }
    if (!options.canRead(origin)) {
      options.audit?.('denied', origin)
      await ws.close({ code: 1008, reason: 'Blocked by Kovo scope.' })
      return
    }
    if (typeof ws.connectToServer !== 'function') {
      await ws.close({ code: 1008, reason: 'Blocked by Kovo scope.' })
      return
    }
    await ws.connectToServer()
  })
}

/**
 * Typed marker for "the browser process itself could not start" (missing executable, sandbox refusal,
 * spawn ENOENT, disconnect before pool init). Every later page visit would fail identically, so callers
 * fail fast on `instanceof` instead of matching message text. Message, `code`, and `cause` are preserved.
 */
export class BrowserLaunchUnavailableError extends Error {
  readonly code?: string
  constructor(message: string, options?: { cause?: unknown; code?: string }) {
    super(message, options?.cause === undefined ? undefined : { cause: options.cause })
    this.name = 'BrowserLaunchUnavailableError'
    if (options?.code !== undefined) this.code = options.code
  }

  /** Wrap any launch failure once; an existing `BrowserLaunchUnavailableError` passes through unchanged. */
  static wrap(err: unknown): BrowserLaunchUnavailableError {
    if (err instanceof BrowserLaunchUnavailableError) return err
    const message = err instanceof Error ? err.message : String(err)
    const code = (err as NodeJS.ErrnoException | null)?.code
    return new BrowserLaunchUnavailableError(message, {
      cause: err,
      ...(typeof code === 'string' ? { code } : {}),
    })
  }
}

export async function launchChromium(deps?: {
  launch?: ChromiumPlaywrightLauncher<PlaywrightBrowserLike>['launch']
  env?: NodeJS.ProcessEnv
}): Promise<PlaywrightBrowserLike> {
  const launchOptions = buildChromiumLaunchOptions({ env: deps?.env })
  try {
    return await launchPlaywrightChromium(launchOptions, deps?.launch)
  } catch (err) {
    throw BrowserLaunchUnavailableError.wrap(err)
  }
}

export const postMessageInstrumentationScript = `
(() => {
  const state = {
    handlers: [],
    hasOnMessage: false,
    observedEvents: 0,
    canaryObserved: false,
    domCanaryTriggered: false,
    sinkTraces: [],
  };
  Object.defineProperty(window, '__kovoBrowserProbe', {
    value: state,
    writable: false,
    configurable: false,
    enumerable: false,
  });

  const inspectHandler = (fn) => {
    try {
      const src = typeof fn === 'function' ? Function.prototype.toString.call(fn) : String(fn);
      const preview = src.slice(0, 300);
      const checksOrigin = /(?:event|evt|e|msg)\\.origin\\s*(?:===|!==|==|!=)|\\.origin\\.endsWith|\\.origin\\.includes|allowedOrigins/i.test(src);
      state.handlers.push({ preview, checksOrigin });
    } catch {
      state.handlers.push({ preview: '[uninspectable handler]', checksOrigin: false });
    }
  };

  const origAdd = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function(type, listener, options) {
    if (this === window && type === 'message' && listener) {
      inspectHandler(listener);
    }
    return origAdd.call(this, type, listener, options);
  };

  const desc = Object.getOwnPropertyDescriptor(window, 'onmessage') ||
               Object.getOwnPropertyDescriptor(Window.prototype, 'onmessage');
  if (desc && desc.set && desc.configurable) {
    Object.defineProperty(window, 'onmessage', {
      configurable: true,
      get() { return desc.get ? desc.get.call(this) : null; },
      set(fn) {
        if (typeof fn === 'function') {
          state.hasOnMessage = true;
          inspectHandler(fn);
        }
        return desc.set.call(this, fn);
      },
    });
  }

  origAdd.call(window, 'message', (ev) => {
    state.observedEvents += 1;
    try {
      const serialized = typeof ev.data === 'string' ? ev.data : JSON.stringify(ev.data ?? '');
      if (serialized && serialized.includes('kovo-pm-canary')) {
        state.canaryObserved = true;
      }
    } catch {}
  }, true);
})();
`

export function buildDomSinkHookScript(canaryToken: string | null): string {
  const tokenJson = JSON.stringify(canaryToken ?? '')
  return `
(() => {
  const probe = window.__kovoBrowserProbe;
  if (!probe || probe.__sinkHookInstalled) return;
  probe.__sinkHookInstalled = true;
  const canary = ${tokenJson};

  const recordSink = (sink, raw) => {
    try {
      const text = typeof raw === 'string' ? raw : JSON.stringify(raw ?? '');
      const preview = String(text).slice(0, 400);
      const containsCanary = Boolean(canary && preview.includes(canary)) || Boolean(canary && String(text).includes(canary));
      const evictAt = containsCanary && probe.sinkTraces.length >= 80 ? probe.sinkTraces.findIndex(t => !t.containsCanary) : -1; // canary-first: noise never starves a canary trace
      if (evictAt >= 0) probe.sinkTraces.splice(evictAt, 1);
      if (probe.sinkTraces.length < 80) probe.sinkTraces.push({ sink, preview, containsCanary, timestamp: Date.now() });
      if (containsCanary) {
        probe.domCanaryTriggered = true;
      }
    } catch {}
  };

  const wrapSetter = (proto, prop, sinkName) => {
    try {
      const d = Object.getOwnPropertyDescriptor(proto, prop);
      if (d && d.set && d.configurable) {
        Object.defineProperty(proto, prop, {
          configurable: true,
          enumerable: d.enumerable,
          get() { return d.get ? d.get.call(this) : ''; },
          set(val) {
            recordSink(sinkName, val);
            return d.set.call(this, val);
          },
        });
      }
    } catch {}
  };

  wrapSetter(Element.prototype, 'innerHTML', 'innerHTML');
  wrapSetter(Element.prototype, 'outerHTML', 'outerHTML');

  try {
    const origWrite = document.write;
    document.write = function(...args) {
      recordSink('document.write', args.join(''));
      return origWrite.apply(this, args);
    };
    const origWriteln = document.writeln;
    document.writeln = function(...args) {
      recordSink('document.write', args.join(''));
      return origWriteln.apply(this, args);
    };
  } catch {}

  try {
    const origEval = window.eval;
    window.eval = function(code) {
      recordSink('eval', code);
      return origEval.call(window, code);
    };
  } catch {}

  try {
    const OrigFunction = window.Function;
    const WrappedFunction = function(...args) {
      recordSink('Function', args.join(','));
      return OrigFunction.apply(this, args);
    };
    WrappedFunction.prototype = OrigFunction.prototype;
    window.Function = WrappedFunction;
  } catch {}

  try {
    const origAssign = Location.prototype.assign;
    if (typeof origAssign === 'function') {
      Location.prototype.assign = function(url) {
        recordSink('location.href', url);
        return origAssign.call(this, url);
      };
    }
    const origReplace = Location.prototype.replace;
    if (typeof origReplace === 'function') {
      Location.prototype.replace = function(url) {
        recordSink('location.href', url);
        return origReplace.call(this, url);
      };
    }
    const hrefDesc = Object.getOwnPropertyDescriptor(Location.prototype, 'href');
    if (hrefDesc && hrefDesc.set && hrefDesc.configurable) {
      Object.defineProperty(Location.prototype, 'href', {
        configurable: true,
        get() { return hrefDesc.get ? hrefDesc.get.call(this) : ''; },
        set(val) {
          recordSink('location.href', val);
          return hrefDesc.set.call(this, val);
        },
      });
    }
  } catch {}

  try {
    const origPostMessage = window.postMessage;
    window.postMessage = function(message, targetOrigin, transfer) {
      recordSink('postMessage', { message, targetOrigin });
      return origPostMessage.apply(this, arguments);
    };
  } catch {}
})();
`
}
