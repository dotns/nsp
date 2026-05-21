// Admin-side QUIC obfuscation status widget.
//
// The card has two render paths: a `status` prop (used by parents that
// already hold the data) and an internal `useWgQuicStatusQuery`
// fallback that polls `/api/wg/quic/status`. Both are exercised here —
// the prop path skips the network, the internal path goes through the
// QueryClient + fetch stub.

import type { WgQuicStatus } from '@/shared/types';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import i18next from 'i18next';
import { I18nextProvider, initReactI18next } from 'react-i18next';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { en } from '@/app/locales/en';
import { zhCN } from '@/app/locales/zh-CN';
import { QuicStatusCard } from '@/features/services/quic-status-card';
import { ThemeProvider } from '@/shared/components/theme-provider';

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

function renderCard(status: WgQuicStatus | null | undefined) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <I18nextProvider i18n={i18next}>
      <QueryClientProvider client={queryClient}>
        <ThemeProvider>
          <QuicStatusCard status={status} />
        </ThemeProvider>
      </QueryClientProvider>
    </I18nextProvider>,
  );
}

describe('quicStatusCard — prop-driven render', () => {
  it('renders the enabled badge and all status fields', () => {
    renderCard({
      enabled: true,
      listen: '0.0.0.0:443',
      mode: 'auto',
      conns: 3,
      active_slots: 2,
      cert_source: 'ACME',
    });

    expect(screen.getByText(en.services.quicStatus.enabled)).toBeInTheDocument();
    expect(screen.getByText('0.0.0.0:443')).toBeInTheDocument();
    expect(screen.getByText('auto')).toBeInTheDocument();
    expect(screen.getByTestId('quic-status-active-slots').textContent).toBe('2');
    expect(screen.queryByText(en.services.quicStatus.activeConnections)).toBeNull();
    expect(screen.getByText('ACME')).toBeInTheDocument();
  });

  it('renders the disabled badge when enabled = false', () => {
    renderCard({
      enabled: false,
      listen: '0.0.0.0:443',
      mode: 'auto',
      conns: 0,
      active_slots: 0,
      cert_source: 'SelfSigned',
    });
    expect(screen.getByText(en.services.quicStatus.disabled)).toBeInTheDocument();
  });
});

describe('quicStatusCard — query fallback', () => {
  let calls: Array<{ url: string }> = [];
  beforeEach(() => {
    calls = [];
    vi.stubGlobal('fetch', async (input: RequestInfo | URL) => {
      const url = input instanceof Request ? input.url : String(input);
      const stripped = url.replace(/^https?:\/\/[^/]+/, '').split('?')[0]!;
      calls.push({ url: stripped });
      return new Response(
        JSON.stringify({
          enabled: true,
          listen: '0.0.0.0:443',
          mode: 'datagram',
          conns: 1,
          active_slots: 1,
          cert_source: 'Static',
        } satisfies WgQuicStatus),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    });
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('issues GET /api/wg/quic/status and renders the response', async () => {
    renderCard(undefined);

    await waitFor(() => {
      expect(calls.find((c) => c.url === '/api/wg/quic/status')).toBeDefined();
    });
    await screen.findByText('Static');
    expect(screen.getByText('datagram')).toBeInTheDocument();
  });
});
