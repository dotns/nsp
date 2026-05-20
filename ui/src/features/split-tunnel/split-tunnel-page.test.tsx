// Coverage for the split-tunnel admin page. The form mirrors
// `SplitTunnelConfig::validate` client-side so the Save button stays
// disabled on the obvious mistakes (empty CN interface when enabled,
// equal marks). Save + Refresh exercise the wire contract through a
// stubbed `fetch`; rendering the badges exercises the runtime status
// pathway.

import type { SplitTunnelStatus } from '@/shared/types';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import i18next from 'i18next';
import { I18nextProvider, initReactI18next } from 'react-i18next';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { en } from '@/app/locales/en';
import { zhCN } from '@/app/locales/zh-CN';
import { SplitTunnelPage } from '@/features/split-tunnel/split-tunnel-page';
import { ThemeProvider } from '@/shared/components/theme-provider';
import { ToasterProvider } from '@/shared/components/ui/toast';
import { queryKeys } from '@/shared/lib/query-keys';

beforeAll(async () => {
  if (!i18next.isInitialized) {
    await i18next.use(initReactI18next).init({
      lng: 'en',
      fallbackLng: 'en',
      resources: {
        'en': { translation: en },
        'zh-CN': { translation: zhCN },
      },
      interpolation: { escapeValue: false },
      returnNull: false,
    });
  }
  else {
    await i18next.changeLanguage('en');
  }
});

interface FetchCall {
  url: string;
  init: RequestInit | undefined;
}

interface StubResponse {
  status: number;
  body: unknown;
}

let originalFetch: typeof globalThis.fetch | undefined;
let calls: FetchCall[] = [];

function installFetchStub(routes: Record<string, StubResponse | ((init: RequestInit | undefined) => StubResponse)>) {
  calls = [];
  originalFetch = globalThis.fetch;
  globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : (input as Request).url;
    calls.push({ url, init });
    const key = Object.keys(routes).find((route) => url.includes(route));
    const handler = key ? routes[key] : undefined;
    const resolved = typeof handler === 'function' ? handler(init) : handler;
    if (!resolved) {
      return new Response(JSON.stringify({ error: 'not stubbed' }), {
        status: 500,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return new Response(JSON.stringify(resolved.body ?? null), {
      status: resolved.status,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as unknown as typeof globalThis.fetch;
}

beforeEach(() => {
  calls = [];
});

afterEach(() => {
  if (originalFetch) {
    globalThis.fetch = originalFetch;
    originalFetch = undefined;
  }
});

function seedStatus(overrides: Partial<SplitTunnelStatus> = {}): SplitTunnelStatus {
  return {
    enabled: false,
    interface_cn: '',
    interface_default: '',
    source: 'auto',
    refresh_interval_secs: 86400,
    mark_cn: 256,
    mark_default: 257,
    mark_outbound_proxies: true,
    ipset: null,
    userspace_wg_mangle_skipped: false,
    degraded: false,
    degraded_reason: null,
    ...overrides,
  };
}

function renderPage(seed: SplitTunnelStatus) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  queryClient.setQueryData(queryKeys.splitTunnel, seed);
  return render(
    <I18nextProvider i18n={i18next}>
      <QueryClientProvider client={queryClient}>
        <ThemeProvider>
          <ToasterProvider>
            <SplitTunnelPage />
          </ToasterProvider>
        </ThemeProvider>
      </QueryClientProvider>
    </I18nextProvider>,
  );
}

function findSaveButton(): HTMLButtonElement {
  return screen.getByRole('button', { name: en.splitTunnel.save }) as HTMLButtonElement;
}

describe('splitTunnelPage', () => {
  it('renders the enabled toggle from status', () => {
    renderPage(seedStatus({ enabled: true, interface_cn: 'eth1' }));
    const toggle = screen.getByLabelText(en.splitTunnel.splitTunnelEnable);
    expect(toggle).toHaveAttribute('data-checked');
  });

  it('saves the full settings via PUT when Save is clicked', async () => {
    installFetchStub({
      '/api/split-tunnel': (init) => {
        // PUT echoes the persisted object back; the body is treated as
        // opaque by the UI, so a minimal object is enough.
        if (init?.method === 'PUT') {
          return {
            status: 200,
            body: {
              enabled: true,
              interface_cn: 'eth1',
              interface_default: '',
              source: 'auto',
              refresh_interval_secs: 86400,
              mark_outbound_proxies: true,
              mark_cn: 256,
              mark_default: 257,
            },
          };
        }
        return { status: 500, body: { error: 'unexpected method' } };
      },
    });

    renderPage(seedStatus({ enabled: false, interface_cn: 'eth1' }));

    // Flip enabled so the form goes dirty without tripping validation.
    fireEvent.click(screen.getByLabelText(en.splitTunnel.splitTunnelEnable));

    await waitFor(() => expect(findSaveButton().disabled).toBe(false));
    await act(async () => {
      fireEvent.click(findSaveButton());
    });

    await waitFor(() => {
      const put = calls.find((c) => c.init?.method === 'PUT' && c.url.endsWith('/api/split-tunnel'));
      expect(put).toBeDefined();
    });
    const put = calls.find((c) => c.init?.method === 'PUT' && c.url.endsWith('/api/split-tunnel'))!;
    const body = JSON.parse(put.init!.body as string);
    expect(body.enabled).toBe(true);
    expect(body.interface_cn).toBe('eth1');
    // The PUT body must carry every required field, including the
    // ones the GET status response doesn't echo back.
    expect(body.source).toBe('auto');
    expect(body.refresh_interval_secs).toBe(86400);
    expect(body.mark_cn).toBe(256);
    expect(body.mark_default).toBe(257);
    expect(body.mark_outbound_proxies).toBe(true);
  });

  it('loads file source and custom interval from status and preserves them on save', async () => {
    installFetchStub({
      '/api/split-tunnel/status': {
        status: 200,
        body: seedStatus({
          enabled: true,
          interface_cn: 'eth1',
          source: 'file:///work/data/cn.list',
          refresh_interval_secs: 7200,
        }),
      },
      '/api/split-tunnel': (init) => {
        if (init?.method === 'PUT') {
          return {
            status: 200,
            body: JSON.parse(init.body as string),
          };
        }
        return { status: 500, body: { error: 'unexpected method' } };
      },
    });

    renderPage(seedStatus({
      enabled: false,
      interface_cn: 'eth1',
      source: 'file:///work/data/cn.list',
      refresh_interval_secs: 7200,
    }));

    const sourceKind = screen.getByLabelText(en.splitTunnel.splitTunnelSourceKind) as HTMLSelectElement;
    expect(sourceKind.value).toBe('file');
    expect(screen.getByLabelText(en.splitTunnel.splitTunnelSourceFilePath)).toHaveValue(
      'file:///work/data/cn.list',
    );
    expect(screen.getByLabelText(en.splitTunnel.splitTunnelRefreshIntervalSecs)).toHaveValue(7200);

    fireEvent.click(screen.getByLabelText(en.splitTunnel.splitTunnelEnable));

    await waitFor(() => expect(findSaveButton().disabled).toBe(false));
    await act(async () => {
      fireEvent.click(findSaveButton());
    });

    await waitFor(() => {
      const put = calls.find((c) => c.init?.method === 'PUT' && c.url.endsWith('/api/split-tunnel'));
      expect(put).toBeDefined();
    });
    const put = calls.find((c) => c.init?.method === 'PUT' && c.url.endsWith('/api/split-tunnel'))!;
    const body = JSON.parse(put.init!.body as string);
    expect(body.enabled).toBe(true);
    expect(body.source).toBe('file:///work/data/cn.list');
    expect(body.refresh_interval_secs).toBe(7200);
  });

  it('refresh-now POSTs /api/split-tunnel/refresh and toasts on success', async () => {
    installFetchStub({
      '/api/split-tunnel/refresh': {
        status: 200,
        body: {
          content_hash: 'blake3:test',
          fetched_at: 1_716_120_000,
          entries_count: 9123,
        },
      },
    });

    renderPage(seedStatus({
      enabled: true,
      interface_cn: 'eth1',
      ipset: {
        name: 'nsp-cn',
        entries: 9123,
        content_hash: 'blake3:abc',
        age_secs: 3_600,
        last_refresh_at: 1_716_120_000,
      },
    }));

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: en.splitTunnel.splitTunnelRefreshNow }));
    });

    await waitFor(() => {
      const post = calls.find((c) =>
        c.init?.method === 'POST' && c.url.endsWith('/api/split-tunnel/refresh'),
      );
      expect(post).toBeDefined();
    });
    expect(
      await screen.findByText(en.splitTunnel.splitTunnelRefreshQueued),
    ).toBeInTheDocument();
  });

  it('keeps Save disabled when marks are equal and shows the inline error', () => {
    renderPage(seedStatus({ enabled: true, interface_cn: 'eth1' }));

    const markDefault = screen.getByLabelText(
      en.splitTunnel.splitTunnelMarkDefault,
    ) as HTMLInputElement;
    fireEvent.change(markDefault, { target: { value: '256' } });

    expect(screen.getByText(en.splitTunnel.errors.marksEqual)).toBeInTheDocument();
    expect(findSaveButton().disabled).toBe(true);
  });

  it('keeps Save disabled when enabled but interface_cn is empty', () => {
    renderPage(seedStatus({ enabled: false, interface_cn: '' }));

    fireEvent.click(screen.getByLabelText(en.splitTunnel.splitTunnelEnable));

    expect(
      screen.getByText(en.splitTunnel.errors.enabledWithoutInterfaceCn),
    ).toBeInTheDocument();
    expect(findSaveButton().disabled).toBe(true);
  });

  it('renders the stale badge when the ipset age exceeds 30 days', () => {
    renderPage(seedStatus({
      enabled: true,
      interface_cn: 'eth1',
      ipset: {
        name: 'nsp-cn',
        entries: 5,
        content_hash: 'blake3:stale',
        // 31 days
        age_secs: 31 * 24 * 3_600,
        last_refresh_at: 1_700_000_000,
      },
    }));

    expect(screen.getByText(en.splitTunnel.splitTunnelIpsetStale)).toBeInTheDocument();
  });

  it('renders the degraded badge when status.degraded is true', () => {
    renderPage(seedStatus({
      enabled: true,
      interface_cn: 'eth1',
      degraded: true,
      degraded_reason: 'apnic fetch failed: connect timeout',
    }));

    expect(screen.getByText(en.splitTunnel.splitTunnelDegradedBadge)).toBeInTheDocument();
  });
});
