import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type AuthManager from '../src/auth.js';
import { clearSecretsCache } from '../src/secrets.js';
import MicrosoftGraphServer from '../src/server.js';

const expressMocks = vi.hoisted(() => {
  type Handler = (req: Record<string, unknown>, res: Record<string, unknown>) => unknown;
  const routes = new Map<string, Handler>();
  const postRoutes = new Map<string, Handler>();
  const app: Record<string, ReturnType<typeof vi.fn>> = {};
  app.set = vi.fn(() => app);
  app.use = vi.fn(() => app);
  app.get = vi.fn((path: string, handler: Handler) => {
    routes.set(path, handler);
    return app;
  });
  app.post = vi.fn((path: string, ...handlers: Handler[]) => {
    postRoutes.set(path, handlers[handlers.length - 1]);
    return app;
  });
  app.listen = vi.fn((...args: unknown[]) => {
    const callback = args.find((arg): arg is () => void => typeof arg === 'function');
    const port = typeof args[0] === 'number' ? args[0] : 0;
    // An unhosted listen binds the wildcard, which is what the real one reports
    // back through address() -- not the `undefined` it was handed.
    const address = typeof args[1] === 'string' ? args[1] : '::';
    callback?.();
    // Shaped like the http.Server Express really returns: server.ts attaches an
    // `error` listener to it, reads address() to log what was actually bound
    // rather than what was requested, and MicrosoftGraphServer.stop() closes it.
    return {
      close: vi.fn(),
      closeIdleConnections: vi.fn(),
      once: vi.fn(),
      address: vi.fn(() => ({ address, family: address.includes(':') ? 'IPv6' : 'IPv4', port })),
    };
  });

  const express = Object.assign(
    vi.fn(() => app),
    {
      json: vi.fn(() => (_req: unknown, _res: unknown, next: () => void) => next()),
      urlencoded: vi.fn(() => (_req: unknown, _res: unknown, next: () => void) => next()),
    }
  );

  return { app, express, routes, postRoutes };
});

const graphToolMocks = vi.hoisted(() => ({
  registerDiscoveryTools: vi.fn(),
  registerGraphTools: vi.fn(),
}));

vi.mock('express', () => ({
  default: expressMocks.express,
}));

vi.mock('../src/graph-tools.js', () => graphToolMocks);

vi.mock('../src/logger.js', () => ({
  default: {
    error: vi.fn(),
    info: vi.fn(),
    warn: vi.fn(),
  },
  enableConsoleLogging: vi.fn(),
}));

function mockAuthManager(): AuthManager {
  return {
    isOAuthModeEnabled: () => false,
    isMultiAccount: vi.fn().mockResolvedValue(false),
    listAccounts: vi.fn().mockResolvedValue([]),
  } as unknown as AuthManager;
}

function mockRequest(path: string) {
  return {
    secure: false,
    protocol: 'http',
    url: path,
    get: vi.fn((header: string) =>
      header.toLowerCase() === 'host' ? 'localhost:3000' : undefined
    ),
  };
}

function mockResponse() {
  const res = {
    json: vi.fn(),
    redirect: vi.fn(),
    status: vi.fn(),
  };
  res.status.mockReturnValue(res);
  return res;
}

async function startHttpServer(options: Record<string, unknown>) {
  const server = new MicrosoftGraphServer(mockAuthManager(), { http: true, ...options });
  await server.initialize('test');
  await server.start();
  return server;
}

describe('allowed scope HTTP behavior', () => {
  beforeEach(() => {
    vi.stubEnv('MS365_MCP_OAUTH_SELECTABLE_SCOPES', undefined);
    expressMocks.routes.clear();
    expressMocks.postRoutes.clear();
    graphToolMocks.registerDiscoveryTools.mockClear();
    graphToolMocks.registerGraphTools.mockClear();
    process.env.MS365_MCP_CLIENT_ID = 'test-client-id';
    process.env.MS365_MCP_TENANT_ID = 'test-tenant';
    delete process.env.MS365_MCP_CLIENT_SECRET;
    delete process.env.MS365_MCP_KEYVAULT_URL;
    clearSecretsCache();
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
    delete process.env.MS365_MCP_CLIENT_ID;
    delete process.env.MS365_MCP_TENANT_ID;
    delete process.env.MS365_MCP_CLIENT_SECRET;
    delete process.env.MS365_MCP_KEYVAULT_URL;
    clearSecretsCache();
  });

  it('advertises effective scopes in OAuth metadata', async () => {
    await startHttpServer({ allowedScopes: 'Mail.Read Files.Read' });
    const handler = expressMocks.routes.get('/.well-known/oauth-authorization-server')!;
    const res = mockResponse();

    await handler(mockRequest('/.well-known/oauth-authorization-server'), res);

    expect(res.json).toHaveBeenCalledWith(
      expect.objectContaining({ scopes_supported: ['Files.Read', 'Mail.Read'] })
    );
  });

  it('preserves client-requested authorize scopes when no allowed scopes are set', async () => {
    await startHttpServer({ enabledTools: 'mail' });
    const handler = expressMocks.routes.get('/authorize')!;
    const res = mockResponse();

    await handler(
      mockRequest(
        '/authorize?response_type=code&redirect_uri=http://localhost:6274/oauth/callback&scope=Calendars.Read&state=abc'
      ),
      res
    );

    const redirectUrl = new URL(res.redirect.mock.calls[0][0]);
    const scopes = redirectUrl.searchParams.get('scope')!.split(' ');
    expect(scopes).toEqual(
      expect.arrayContaining(['Calendars.Read', 'User.Read', 'offline_access'])
    );
    expect(scopes).not.toContain('Mail.Read');
  });

  it('uses allowed-scope-filtered permissions in authorize redirects', async () => {
    await startHttpServer({ allowedScopes: 'Mail.Read' });
    const handler = expressMocks.routes.get('/authorize')!;
    const res = mockResponse();

    await handler(
      mockRequest(
        '/authorize?response_type=code&redirect_uri=http://localhost:6274/oauth/callback&scope=Calendars.Read&state=abc'
      ),
      res
    );

    const redirectUrl = new URL(res.redirect.mock.calls[0][0]);
    const scopes = redirectUrl.searchParams.get('scope')!.split(' ');
    expect(scopes).toEqual(expect.arrayContaining(['Mail.Read', 'User.Read', 'offline_access']));
    expect(scopes).not.toContain('Calendars.Read');
  });

  it('advertises selectable read scopes alongside the existing scopes in both metadata documents', async () => {
    vi.stubEnv('MS365_MCP_OAUTH_SELECTABLE_SCOPES', 'Mail.Read');
    await startHttpServer({ allowedScopes: 'Mail.ReadWrite' });
    for (const path of [
      '/.well-known/oauth-authorization-server',
      '/.well-known/oauth-protected-resource',
    ]) {
      const res = mockResponse();
      await expressMocks.routes.get(path)!(mockRequest(path), res);
      expect(res.json).toHaveBeenCalledWith(
        expect.objectContaining({ scopes_supported: ['Mail.ReadWrite', 'Mail.Read'] })
      );
    }
  });

  it.each([
    ['Mail.Read', ['Mail.Read']],
    ['Mail.Read Mail.ReadWrite', ['Mail.Read', 'Mail.ReadWrite']],
    [undefined, ['Mail.ReadWrite', 'Calendars.Read']],
  ])(
    'forwards the selected scopes (%s) and keeps the existing default',
    async (scope, expected) => {
      vi.stubEnv('MS365_MCP_OAUTH_SELECTABLE_SCOPES', 'Mail.Read');
      await startHttpServer({ allowedScopes: 'Mail.ReadWrite', extraScopes: 'Calendars.Read' });
      const url = new URL('http://localhost:3000/authorize');
      if (scope !== undefined) url.searchParams.set('scope', scope);
      const res = mockResponse();
      await expressMocks.routes.get('/authorize')!(mockRequest(url.pathname + url.search), res);
      const redirect = new URL(res.redirect.mock.calls[0][0]);
      expect(redirect.searchParams.get('scope')?.split(' ')).toEqual([
        ...expected,
        'User.Read',
        'offline_access',
      ]);
    }
  );

  it.each(['scope=Mail.Send', 'scope=', 'scope=Mail.Read&scope=Mail.ReadWrite'])(
    'rejects invalid authorize scope parameters (%s)',
    async (query) => {
      vi.stubEnv('MS365_MCP_OAUTH_SELECTABLE_SCOPES', 'Mail.Read');
      await startHttpServer({ allowedScopes: 'Mail.ReadWrite' });
      const res = mockResponse();
      await expressMocks.routes.get('/authorize')!(mockRequest(`/authorize?${query}`), res);
      expect(res.status).toHaveBeenCalledWith(400);
      expect(res.json).toHaveBeenCalledWith({ error: 'invalid_scope' });
      expect(res.redirect).not.toHaveBeenCalled();
    }
  );

  it('rejects a configuration that would expand the default grant', async () => {
    vi.stubEnv('MS365_MCP_OAUTH_SELECTABLE_SCOPES', 'Mail.ReadWrite');
    await expect(startHttpServer({ allowedScopes: 'Mail.Read' })).rejects.toThrow(
      'scopes covered by the default OAuth scopes'
    );
  });

  it('rejects selectable scopes in OBO mode', async () => {
    vi.stubEnv('MS365_MCP_OAUTH_SELECTABLE_SCOPES', 'Mail.Read');
    process.env.MS365_MCP_CLIENT_SECRET = 'secret';
    await expect(startHttpServer({ allowedScopes: 'Mail.ReadWrite', obo: true })).rejects.toThrow(
      'requires direct Graph OAuth'
    );
  });

  it('lets Microsoft redeem the code with the scopes requested at authorize', async () => {
    vi.stubEnv('MS365_MCP_OAUTH_SELECTABLE_SCOPES', 'Mail.Read');
    const token = { access_token: 'test-token', scope: 'Mail.Read User.Read' };
    const fetchToken = vi.fn().mockResolvedValue(Response.json(token));
    vi.stubGlobal('fetch', fetchToken);
    await startHttpServer({ allowedScopes: 'Mail.ReadWrite' });
    const res = mockResponse();
    await expressMocks.postRoutes.get('/token')!(
      {
        ...mockRequest('/token'),
        body: {
          grant_type: 'authorization_code',
          code: 'test-code',
          redirect_uri: 'http://localhost:6274/oauth/callback',
        },
      },
      res
    );
    const body = fetchToken.mock.calls[0][1].body as URLSearchParams;
    expect(body.has('scope')).toBe(false);
    expect(res.json).toHaveBeenCalledWith(token);
  });

  it.each([
    ['Mail.Read', 'Mail.Read User.Read'],
    [undefined, null],
  ])('forwards the requested refresh scopes (%s)', async (scope, expected) => {
    vi.stubEnv('MS365_MCP_OAUTH_SELECTABLE_SCOPES', 'Mail.Read');
    const fetchToken = vi.fn().mockResolvedValue(Response.json({ access_token: 'test-token' }));
    vi.stubGlobal('fetch', fetchToken);
    await startHttpServer({ allowedScopes: 'Mail.ReadWrite' });
    const res = mockResponse();
    await expressMocks.postRoutes.get('/token')!(
      {
        ...mockRequest('/token'),
        body: { grant_type: 'refresh_token', refresh_token: 'test-refresh', scope },
      },
      res
    );
    const body = fetchToken.mock.calls[0][1].body as URLSearchParams;
    expect(body.get('scope')).toBe(expected);
    expect(res.json).toHaveBeenCalledWith({ access_token: 'test-token' });
  });

  it.each([['Mail.Send'], [''], [['Mail.Read', 'Mail.ReadWrite']]])(
    'rejects invalid refresh scopes (%j) before contacting Microsoft',
    async (scope) => {
      vi.stubEnv('MS365_MCP_OAUTH_SELECTABLE_SCOPES', 'Mail.Read');
      const fetchToken = vi.fn();
      vi.stubGlobal('fetch', fetchToken);
      await startHttpServer({ allowedScopes: 'Mail.ReadWrite' });
      const res = mockResponse();
      await expressMocks.postRoutes.get('/token')!(
        {
          ...mockRequest('/token'),
          body: { grant_type: 'refresh_token', refresh_token: 'test-refresh', scope },
        },
        res
      );
      expect(res.status).toHaveBeenCalledWith(400);
      expect(res.json).toHaveBeenCalledWith({ error: 'invalid_scope' });
      expect(fetchToken).not.toHaveBeenCalled();
    }
  );

  it('keeps OBO protected-resource metadata ahead of allowed scopes', async () => {
    process.env.MS365_MCP_CLIENT_SECRET = 'secret';
    clearSecretsCache();
    await startHttpServer({ allowedScopes: 'Mail.Read', obo: true });
    const handler = expressMocks.routes.get('/.well-known/oauth-protected-resource')!;
    const res = mockResponse();

    await handler(mockRequest('/.well-known/oauth-protected-resource'), res);

    expect(res.json).toHaveBeenCalledWith(
      expect.objectContaining({ scopes_supported: ['test-client-id/access_as_user'] })
    );
  });

  it('advertises OBO scope in authorization-server metadata', async () => {
    process.env.MS365_MCP_CLIENT_SECRET = 'secret';
    clearSecretsCache();
    await startHttpServer({ allowedScopes: 'Mail.Read', obo: true });
    const handler = expressMocks.routes.get('/.well-known/oauth-authorization-server')!;
    const res = mockResponse();

    await handler(mockRequest('/.well-known/oauth-authorization-server'), res);

    expect(res.json).toHaveBeenCalledWith(
      expect.objectContaining({ scopes_supported: ['test-client-id/access_as_user'] })
    );
  });

  it('passes allowed scopes to tool registration', () => {
    const server = new MicrosoftGraphServer(mockAuthManager(), {
      allowedScopes: 'Mail.Read',
      enabledTools: 'mail',
      http: true,
    });
    Object.assign(server, { graphClient: {}, version: 'test' });

    (server as unknown as { createMcpServer: () => unknown }).createMcpServer();

    expect(graphToolMocks.registerGraphTools).toHaveBeenCalledWith(
      expect.anything(),
      {},
      expect.objectContaining({
        enabledTools: 'mail',
        allowedScopes: 'Mail.Read',
        httpMode: true,
        userFields: undefined,
      })
    );
  });
});
