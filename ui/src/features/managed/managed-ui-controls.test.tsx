import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { createMemoryHistory, createRouter, RouterProvider } from '@tanstack/react-router';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import i18next from 'i18next';
import { I18nextProvider, initReactI18next } from 'react-i18next';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { en } from '@/app/locales/en';
import { zhCN } from '@/app/locales/zh-CN';
import { routeTree } from '@/app/routeTree.gen';
import { ManagedBanner, ManagedModeProvider, useManagedMode } from '@/features/managed/managed-mode';
import { useStatusQuery } from '@/features/services/api';
import { WgPeerCard } from '@/features/users/components/wg-peer-card';
import { ThemeProvider } from '@/shared/components/theme-provider';
import { ToasterProvider } from '@/shared/components/ui/toast';
import { apiRequest } from '@/shared/lib/http';
import { queryKeys } from '@/shared/lib/query-keys';
import { authStore } from '@/shared/stores/auth';

function expectControl(element: HTMLElement, mode: 'managed' | 'standalone') {
  if (element.getAttribute('role') === 'switch') {
    if (mode === 'managed')
      expect(element).toHaveAttribute('aria-disabled', 'true');
    else
      expect(element).not.toHaveAttribute('aria-disabled', 'true');
    return;
  }
  if (mode === 'managed')
    expect(element).toBeDisabled();
  else
    expect(element).toBeEnabled();
}

beforeAll(async () => {
  if (!i18next.isInitialized) {
    await i18next.use(initReactI18next).init({
      lng: 'en',
      fallbackLng: 'en',
      resources: { 'en': { translation: en }, 'zh-CN': { translation: zhCN } },
      interpolation: { escapeValue: false },
      returnNull: false,
    });
  }
  else {
    await i18next.changeLanguage('en');
  }
});

async function renderPage(path: string, mode: 'managed' | 'standalone', enabled = false, withRule = false) {
  authStore.set('test-token', Math.floor(Date.now() / 1000) + 3600);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 60_000 } } });
  client.setQueryData(queryKeys.users, [{
    id: 'u-1',
    name: 'alice',
    created_at: 1_700_000_000,
    ss_enabled: enabled,
    wg_enabled: enabled,
    proxy_enabled: enabled,
  }]);
  if (enabled)
    client.setQueryData(queryKeys.userWgPeers('u-1'), []);
  client.setQueryData(queryKeys.dns, {
    enabled: false,
    port: null,
    primary_bind: null,
    secondary_bind: null,
    query_timeout_ms: null,
    primary_upstreams: [],
    secondary_upstreams: [],
  });
  client.setQueryData(queryKeys.splitTunnel, {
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
  });
  client.setQueryData(queryKeys.iptables(), withRule
    ? [{
        id: 'rule-1',
        source: 'user',
        priority: 0,
        table: 'filter',
        chain: 'INPUT',
        spec: '-p tcp --dport 22 -j ACCEPT',
        comment_tag: 'test',
        created_at: 1_700_000_000,
        updated_at: 1_700_000_000,
      }]
    : []);
  client.setQueryData(queryKeys.settings, {
    domain: null,
    wg_subnet: null,
    ss_listen_port: 8388,
    wg_listen_port: 51820,
    token_generation: 1,
    updated_at: 1_700_000_000,
  });
  if (path === '/services')
    client.setQueryData(queryKeys.ssStatus, { running: true, available: true, users: 0, reload_count: 0, last_swap_ms: 0 });
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
    const url = input instanceof Request ? input.url : String(input);
    const body = url.endsWith('/api/status')
      ? { version: 'test', deployment_mode: mode, ss_enabled: false, wg_enabled: false, proxy_enabled: false }
      : { available: true, running: false, metrics: [] };
    return new Response(JSON.stringify(body), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }));
  const router = createRouter({
    routeTree,
    history: createMemoryHistory({ initialEntries: [path] }),
    defaultPendingMs: 0,
  });
  render(
    <I18nextProvider i18n={i18next}>
      <QueryClientProvider client={client}>
        <ThemeProvider><ToasterProvider><RouterProvider router={router} /></ToasterProvider></ThemeProvider>
      </QueryClientProvider>
    </I18nextProvider>,
  );
  await router.load();
  await waitFor(() => {
    expect(client.getQueryData(queryKeys.status)).toHaveProperty('deployment_mode', mode);
    if (mode === 'managed')
      expect(screen.getByRole('status')).toHaveTextContent('managed by the control center');
  });
  return client;
}

function Probe() {
  const managed = useManagedMode();
  return (
    <>
      <ManagedBanner />
      <button type="button" disabled={managed}>Save business settings</button>
    </>
  );
}

function mount(mode: 'managed' | 'standalone' | 'unknown') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <ManagedModeProvider mode={mode}><Probe /></ManagedModeProvider>
    </QueryClientProvider>,
  );
  return client;
}

function StatusProbe() {
  const status = useStatusQuery();
  return <div data-testid="mode">{status.data?.deployment_mode}</div>;
}

function renderPeerCard(mode: 'managed' | 'standalone') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 60_000 } } });
  client.setQueryData(queryKeys.userWgPeers('u-1'), [{
    id: 'peer-1',
    user_id: 'u-1',
    name: 'alice',
    label: 'phone',
    public_key: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
    allowed_ip: '10.0.0.2/32',
    endpoint: null,
    keepalive: null,
    has_psk: true,
    tunnel_enabled: false,
    created_at: 1_700_000_000,
    updated_at: 1_700_000_000,
    rx_bytes: 0,
    tx_bytes: 0,
    last_handshake_secs: null,
  }]);
  client.setQueryData(queryKeys.userWgPeerRate('u-1', 'peer-1'), { kbps: 0 });
  render(
    <I18nextProvider i18n={i18next}>
      <QueryClientProvider client={client}>
        <ThemeProvider>
          <ToasterProvider>
            <ManagedModeProvider mode={mode}>
              <WgPeerCard userId="u-1" wgEnabled unavailable={false} paused={false} onPeerCreated={vi.fn()} onPeerRotated={vi.fn()} />
            </ManagedModeProvider>
          </ToasterProvider>
        </ThemeProvider>
      </QueryClientProvider>
    </I18nextProvider>,
  );
}

afterEach(() => vi.unstubAllGlobals());

describe('managed ownership', () => {
  it.each(['managed', 'standalone'] as const)('gates user create and protocol toggles for %s', async (mode) => {
    await renderPage('/users', mode);
    expectControl(screen.getByRole('button', { name: en.users.newUser }), mode);
    expectControl(screen.getByRole('switch', { name: en.users.toggleSsAria.replace('{{name}}', 'alice') }), mode);
    expectControl(screen.getByRole('switch', { name: en.users.toggleWgAria.replace('{{name}}', 'alice') }), mode);
    expectControl(screen.getByRole('switch', { name: en.users.toggleProxyAria.replace('{{name}}', 'alice') }), mode);
    expectControl(screen.getByRole('button', { name: en.users.deleteAria.replace('{{name}}', 'alice') }), mode);
    expect(screen.getByRole('button', { name: en.common.signOut })).toBeEnabled();
    expect(screen.getByRole('textbox', { name: en.users.searchAria })).toBeEnabled();
  });

  it.each(['managed', 'standalone'] as const)('gates user detail editing for %s', async (mode) => {
    await renderPage('/users/alice', mode);
    expectControl(screen.getByRole('switch', { name: en.userDetail.toggleAria.replace('{{title}}', en.userDetail.shadowsocks.title) }), mode);
    expectControl(screen.getByRole('switch', { name: en.userDetail.toggleAria.replace('{{title}}', en.userDetail.proxy.title) }), mode);
    expectControl(screen.getByRole('switch', { name: en.userDetail.toggleAria.replace('{{title}}', en.userDetail.wireguard.title) }), mode);
    expectControl(screen.getByRole('button', { name: en.userDetail.danger.button }), mode);
    expectControl(screen.getByLabelText(en.userDetail.expiry.label), mode);
  });

  it.each(['managed', 'standalone'] as const)('gates active user credentials and rates for %s', async (mode) => {
    await renderPage('/users/alice', mode, true);
    expectControl(screen.getByRole('button', { name: en.userDetail.shadowsocks.rotate }), mode);
    expectControl(screen.getByRole('button', { name: en.userDetail.proxy.rotate }), mode);
    expectControl(screen.getByRole('button', { name: en.userDetail.shadowsocks.ssPortOverride }), mode);
    expectControl(screen.getByLabelText(en.userDetail.shadowsocks.ssRateInputAria), mode);
    expectControl(screen.getByRole('button', { name: en.userDetail.wireguard.peers.addDevice }), mode);
  });

  it.each(['managed', 'standalone'] as const)('gates peer and tunnel operations for %s', async (mode) => {
    renderPeerCard(mode);
    await screen.findByTestId('wg-peer-row-peer-1');
    expectControl(screen.getByRole('button', { name: en.userDetail.wireguard.peers.addDevice }), mode);
    expectControl(screen.getByRole('button', { name: en.userDetail.wireguard.peers.edit }), mode);
    expectControl(screen.getByRole('button', { name: en.userDetail.wireguard.peers.rotate }), mode);
    expectControl(screen.getByRole('button', { name: en.userDetail.wireguard.peers.delete }), mode);
    expectControl(screen.getByRole('switch', { name: en.userDetail.wireguard.peers.tunnel.toggleAria.replace('{{label}}', 'phone') }), mode);
    expectControl(screen.getByLabelText(en.userDetail.wireguard.peers.peerRateInputAria), mode);
  });

  it.each(['managed', 'standalone'] as const)('gates DNS and split tunnel editing for %s', async (mode) => {
    await renderPage('/dns', mode);
    expectControl(screen.getByRole('switch', { name: en.dns.enabled }), mode);
    expectControl(screen.getAllByRole('button', { name: en.dns.addUpstream })[0]!, mode);
    if (mode === 'standalone') {
      fireEvent.change(screen.getByLabelText(en.dns.port), { target: { value: '5353' } });
      expect(screen.getByRole('button', { name: en.dns.save })).toBeEnabled();
    }
    else {
      expect(screen.getByRole('button', { name: en.dns.save })).toBeDisabled();
    }
  });

  it.each(['managed', 'standalone'] as const)('gates split tunnel policy and refresh for %s', async (mode) => {
    await renderPage('/split-tunnel', mode);
    expectControl(screen.getByRole('switch', { name: en.splitTunnel.splitTunnelEnable }), mode);
    expectControl(screen.getByRole('switch', { name: en.splitTunnel.splitTunnelMarkOutboundProxies }), mode);
    expectControl(screen.getByRole('button', { name: en.splitTunnel.splitTunnelRefreshNow }), mode);
    if (mode === 'standalone') {
      fireEvent.change(screen.getByLabelText(en.splitTunnel.splitTunnelInterfaceCn), { target: { value: 'wg-cn' } });
      expect(screen.getByRole('button', { name: en.splitTunnel.save })).toBeEnabled();
    }
    else {
      expect(screen.getByRole('button', { name: en.splitTunnel.save })).toBeDisabled();
    }
  });

  it.each(['managed', 'standalone'] as const)('gates firewall rules for %s', async (mode) => {
    await renderPage('/iptables', mode, false, true);
    expectControl(screen.getByRole('button', { name: en.iptables.newRuleAria }), mode);
    expectControl(screen.getByRole('button', { name: en.iptables.reconcileAria }), mode);
    expectControl(screen.getByRole('button', { name: en.iptables.deleteAria.replace('{{id}}', 'rule-1') }), mode);
  });

  it.each(['managed', 'standalone'] as const)('shows listen ports from the node configuration read-only for %s', async (mode) => {
    await renderPage('/settings', mode);
    const ssPort = screen.getByLabelText(en.settings.network.ssPortLabel);
    const wgPort = screen.getByLabelText(en.settings.network.wgPortLabel);
    expect(ssPort).toHaveAttribute('readonly');
    expect(ssPort).toHaveValue(8388);
    expect(wgPort).toHaveAttribute('readonly');
    expect(wgPort).toHaveValue(51820);
  });

  it.each(['managed', 'standalone'] as const)('gates business settings and keeps password maintenance for %s', async (mode) => {
    await renderPage('/settings', mode);
    expectControl(screen.getByLabelText(en.settings.network.domainLabel), mode);
    expectControl(screen.getByLabelText(en.settings.network.subnetLabel), mode);
    expectControl(screen.getByRole('button', { name: en.settings.reload }), mode);
    expect(screen.getByLabelText(en.settings.credentials.newPassword)).toBeEnabled();
  });

  it.each(['managed', 'standalone'] as const)('gates service start for %s', async (mode) => {
    await renderPage('/services', mode);
    expectControl(screen.getByRole('button', { name: en.services.startAria.replace('{{name}}', 'Proxy') }), mode);
    expectControl(screen.getByRole('button', { name: en.services.stopAria.replace('{{name}}', 'Shadowsocks') }), mode);
  });

  it('shows persistent ownership and disables business editing in managed mode', () => {
    mount('managed');
    expect(screen.getByRole('status')).toHaveTextContent('managed by the control center');
    expect(screen.getByRole('button', { name: 'Save business settings' })).toBeDisabled();
  });

  it('keeps standalone editing available', () => {
    mount('standalone');
    expect(screen.queryByRole('status')).toBeNull();
    expect(screen.getByRole('button', { name: 'Save business settings' })).toBeEnabled();
  });

  it('holds business editing until deployment mode is known', () => {
    mount('unknown');
    expect(screen.queryByRole('status')).toBeNull();
    expect(screen.getByRole('button', { name: 'Save business settings' })).toBeDisabled();
  });

  it('surfaces ownership and requests a mode refresh after a stale mutation', async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    let statusReads = 0;
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = input instanceof Request ? input.url : String(input);
      if (url.endsWith('/api/status')) {
        statusReads += 1;
        return new Response(JSON.stringify({ deployment_mode: statusReads === 1 ? 'standalone' : 'managed' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ code: 'managed_by_center' }), {
        status: 409,
        headers: { 'Content-Type': 'application/json' },
      });
    }));
    render(
      <QueryClientProvider client={client}>
        <ThemeProvider>
          <ToasterProvider>
            <ManagedModeProvider mode="standalone"><StatusProbe /></ManagedModeProvider>
          </ToasterProvider>
        </ThemeProvider>
      </QueryClientProvider>,
    );
    await screen.findByText('standalone');
    await expect(apiRequest('/api/dns', { method: 'PUT', body: {} }))
      .rejects
      .toThrow('managed by the control center');
    await screen.findByText('managed');
    await screen.findByText('Business settings are managed by the control center.');
    expect(statusReads).toBe(2);
  });
});
