// Gating tests for the DnsPage save button. The page mirrors
// `dns_driver::validate` client-side: enabling DNS without any
// upstream, or entering a wildcard bind, must keep Save disabled so
// the operator never sends a request the server would reject anyway.

import type { DnsConfig } from '@/shared/types';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import i18next from 'i18next';
import { I18nextProvider, initReactI18next } from 'react-i18next';
import { beforeAll, describe, expect, it } from 'vitest';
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

function renderPage(seed: DnsConfig) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  queryClient.setQueryData(queryKeys.dns, seed);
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
});
