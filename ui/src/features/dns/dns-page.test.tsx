// Gating tests for the DnsPage save button. The page mirrors
// `dns_driver::validate` client-side: enabling DNS without any
// upstream, or entering a wildcard bind, must keep Save disabled so
// the operator never sends a request the server would reject anyway.

import type { DnsConfig } from '@/shared/types';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import i18next from 'i18next';
import { I18nextProvider, initReactI18next } from 'react-i18next';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { en } from '@/app/locales/en';
import { zhCN } from '@/app/locales/zh-CN';
import { DnsPage } from '@/features/dns/dns-page';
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

function renderWithClient(queryClient: QueryClient) {
  return render(
    <I18nextProvider i18n={i18next}>
      <QueryClientProvider client={queryClient}>
        <ThemeProvider>
          <ToasterProvider>
            <DnsPage />
          </ToasterProvider>
        </ThemeProvider>
      </QueryClientProvider>
    </I18nextProvider>,
  );
}

function renderPage(seed: DnsConfig) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  queryClient.setQueryData(queryKeys.dns, seed);
  return renderWithClient(queryClient);
}

function renderWithoutSeed() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return { queryClient, view: renderWithClient(queryClient) };
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function findSaveButton(): HTMLButtonElement {
  // There are two buttons that share the "Save & hot-reload" label —
  // the page-level submit and the confirm dialog's destructive button.
  // The dialog is not mounted until clicked, so the first/only match
  // before confirming is always the page button.
  return screen.getByRole('button', { name: en.dns.save }) as HTMLButtonElement;
}

describe('dnsPage gating', () => {
  it('keeps Save disabled when enabled is true but both upstream groups are empty', () => {
    renderPage({
      enabled: true,
      port: null,
      primary_bind: null,
      secondary_bind: null,
      query_timeout_ms: null,
      primary_upstreams: [],
      secondary_upstreams: [],
    });
    expect(findSaveButton().disabled).toBe(true);
    expect(screen.getByText(en.dns.errorEnabledNoUpstreams)).toBeInTheDocument();
  });

  it('keeps Save disabled when a wildcard bind is entered', () => {
    renderPage({
      enabled: true,
      port: null,
      primary_bind: null,
      secondary_bind: null,
      query_timeout_ms: null,
      primary_upstreams: [{ url: 'udp://1.1.1.1:53', tls_insecure: false, tls_server_name: null }],
      secondary_upstreams: [],
    });
    // Before any edit the form matches the server snapshot, so Save
    // is disabled for dirty=false. Wiggle the bind to a wildcard so we
    // hit the validation branch with dirty=true.
    const bind = screen.getByLabelText(en.dns.primaryBind) as HTMLInputElement;
    fireEvent.change(bind, { target: { value: '0.0.0.0' } });
    expect(screen.getByText(en.dns.errorWildcardBind)).toBeInTheDocument();
    expect(findSaveButton().disabled).toBe(true);
  });

  it('enables Save after the operator adds an upstream URL', () => {
    renderPage({
      enabled: true,
      port: null,
      primary_bind: null,
      secondary_bind: null,
      query_timeout_ms: null,
      primary_upstreams: [],
      secondary_upstreams: [],
    });
    expect(findSaveButton().disabled).toBe(true);
    const [addBtn] = screen.getAllByRole('button', { name: en.dns.addUpstream });
    expect(addBtn).toBeDefined();
    fireEvent.click(addBtn!);
    const url = screen.getByLabelText(en.dns.upstreamUrl) as HTMLInputElement;
    fireEvent.change(url, { target: { value: 'udp://1.1.1.1:53' } });
    expect(findSaveButton().disabled).toBe(false);
  });

  it('does not block a wildcard primary bind when the primary group is empty (secondary-only config)', () => {
    renderPage({
      enabled: true,
      port: null,
      primary_bind: null,
      secondary_bind: null,
      query_timeout_ms: null,
      primary_upstreams: [],
      secondary_upstreams: [{ url: 'udp://1.1.1.1:53', tls_insecure: false, tls_server_name: null }],
    });
    const bind = screen.getByLabelText(en.dns.primaryBind) as HTMLInputElement;
    fireEvent.change(bind, { target: { value: '0.0.0.0' } });
    // Server accepts a wildcard bind on the inactive primary group, so
    // the UI must not surface the wildcard error or block Save.
    expect(screen.queryByText(en.dns.errorWildcardBind)).toBeNull();
    expect(findSaveButton().disabled).toBe(false);
  });

  it('does not block a wildcard secondary bind when the secondary group is empty (primary-only config)', () => {
    renderPage({
      enabled: true,
      port: null,
      primary_bind: null,
      secondary_bind: null,
      query_timeout_ms: null,
      primary_upstreams: [{ url: 'udp://1.1.1.1:53', tls_insecure: false, tls_server_name: null }],
      secondary_upstreams: [],
    });
    const bind = screen.getByLabelText(en.dns.secondaryBind) as HTMLInputElement;
    fireEvent.change(bind, { target: { value: '::' } });
    expect(screen.queryByText(en.dns.errorWildcardBind)).toBeNull();
    expect(findSaveButton().disabled).toBe(false);
  });

  it('blocks a wildcard secondary bind once the secondary group becomes active', () => {
    renderPage({
      enabled: true,
      port: null,
      primary_bind: null,
      secondary_bind: null,
      query_timeout_ms: null,
      primary_upstreams: [{ url: 'udp://1.1.1.1:53', tls_insecure: false, tls_server_name: null }],
      secondary_upstreams: [{ url: 'udp://8.8.8.8:53', tls_insecure: false, tls_server_name: null }],
    });
    const bind = screen.getByLabelText(en.dns.secondaryBind) as HTMLInputElement;
    fireEvent.change(bind, { target: { value: '0.0.0.0' } });
    expect(screen.getByText(en.dns.errorWildcardBind)).toBeInTheDocument();
    expect(findSaveButton().disabled).toBe(true);
  });

  it('does not block a wildcard primary bind when DNS is disabled, even with filled primary upstreams', () => {
    renderPage({
      enabled: false,
      port: null,
      primary_bind: null,
      secondary_bind: null,
      query_timeout_ms: null,
      primary_upstreams: [{ url: 'udp://1.1.1.1:53', tls_insecure: false, tls_server_name: null }],
      secondary_upstreams: [],
    });
    const bind = screen.getByLabelText(en.dns.primaryBind) as HTMLInputElement;
    fireEvent.change(bind, { target: { value: '0.0.0.0' } });
    // Server skips bind validation when cfg.enabled is false, so the
    // UI must not surface the wildcard error or block Save.
    expect(screen.queryByText(en.dns.errorWildcardBind)).toBeNull();
    expect(findSaveButton().disabled).toBe(false);
  });

  it('does not block a wildcard secondary bind when DNS is disabled, even with filled secondary upstreams', () => {
    renderPage({
      enabled: false,
      port: null,
      primary_bind: null,
      secondary_bind: null,
      query_timeout_ms: null,
      primary_upstreams: [],
      secondary_upstreams: [{ url: 'udp://1.1.1.1:53', tls_insecure: false, tls_server_name: null }],
    });
    const bind = screen.getByLabelText(en.dns.secondaryBind) as HTMLInputElement;
    fireEvent.change(bind, { target: { value: '::' } });
    expect(screen.queryByText(en.dns.errorWildcardBind)).toBeNull();
    expect(findSaveButton().disabled).toBe(false);
  });
});

describe('dnsPage initial loading and error states', () => {
  it('shows a loading state and hides editable controls while the initial query is pending', () => {
    // A fetch that never resolves keeps isPending=true and dns.data=undefined
    // so the page must render its loading surface and suppress the form.
    vi.stubGlobal('fetch', vi.fn(() => new Promise<Response>(() => {})));
    renderWithoutSeed();

    expect(screen.getByText(en.dns.loadingTitle)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: en.dns.save })).toBeNull();
    expect(screen.queryByRole('button', { name: en.dns.addUpstream })).toBeNull();
  });

  it('keeps hosts and upstream TLS files it does not edit when saving', async () => {
    const seed: DnsConfig = {
      enabled: true,
      port: null,
      primary_bind: '22.0.0.1',
      secondary_bind: '22.0.0.2',
      query_timeout_ms: null,
      primary_upstreams: [{
        url: 'tls://43.239.85.8',
        tls_insecure: false,
        tls_server_name: 'www.example.net',
        tls_ca: '/etc/nsp/dns/ca.pem',
        tls_client_cert: '/etc/nsp/dns/client.pem',
        tls_client_key: '/etc/nsp/dns/client-key.pem',
      }],
      secondary_upstreams: [],
      hosts: { 'k.cloud.com': '22.0.0.1' },
    };
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) =>
      new Response(init?.body as string, {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }));
    vi.stubGlobal('fetch', fetchMock);
    renderPage(seed);

    fireEvent.change(screen.getByLabelText(en.dns.queryTimeoutMs), { target: { value: '3000' } });
    fireEvent.click(findSaveButton());
    const confirm = screen.getAllByRole('button', { name: en.dns.save });
    fireEvent.click(confirm[confirm.length - 1]!);

    const isPut = (call: Parameters<typeof fetchMock>) => call[1]?.method === 'PUT';
    await waitFor(() => expect(fetchMock.mock.calls.some(isPut)).toBe(true));
    const put = fetchMock.mock.calls.find(isPut)!;
    const body = JSON.parse(put[1]!.body as string) as DnsConfig;
    expect(body.query_timeout_ms).toBe(3000);
    expect(body.hosts).toEqual(seed.hosts);
    expect(body.primary_upstreams[0]).toEqual(seed.primary_upstreams[0]);
  });

  it('shows an error alert with a retry action when the initial query fails', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        new Response(JSON.stringify({ error: 'driver-unavailable' }), {
          status: 503,
          headers: { 'Content-Type': 'application/json' },
        })),
    );
    renderWithoutSeed();

    await waitFor(() =>
      expect(screen.getByText(en.dns.errorTitle)).toBeInTheDocument());
    // Body includes the ApiError.message which is shaped as `HTTP <status>: <code>`.
    expect(screen.getByText(/driver-unavailable/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: en.common.retry })).toBeInTheDocument();
    // Editable controls must stay out of the DOM until a server snapshot lands.
    expect(screen.queryByRole('button', { name: en.dns.save })).toBeNull();
    expect(screen.queryByRole('button', { name: en.dns.addUpstream })).toBeNull();
  });

  it('renders the form once data lands after retrying from the error state', async () => {
    const fetchMock = vi.fn(async () =>
      new Response(JSON.stringify({ error: 'driver-unavailable' }), {
        status: 503,
        headers: { 'Content-Type': 'application/json' },
      }));
    vi.stubGlobal('fetch', fetchMock);
    renderWithoutSeed();

    const retry = await screen.findByRole('button', { name: en.common.retry });

    const success: DnsConfig = {
      enabled: false,
      port: null,
      primary_bind: null,
      secondary_bind: null,
      query_timeout_ms: null,
      primary_upstreams: [],
      secondary_upstreams: [],
    };
    fetchMock.mockImplementationOnce(async () =>
      new Response(JSON.stringify(success), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }));

    fireEvent.click(retry);
    await waitFor(() =>
      expect(screen.queryByText(en.dns.errorTitle)).toBeNull());
    expect(screen.getByRole('button', { name: en.dns.save })).toBeDisabled();
  });
});
