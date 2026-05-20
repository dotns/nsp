// SS-002 P7: per-user Shadowsocks rate row inside UserDetailPage.
//
// Mirrors the SS port row tests: mounts `SsRateRow` directly with a
// fetch stub so we can assert the PUT body shape and the inline
// validation behaviour. The full route would drag in `useParams` and
// the status queries that the rate flow itself doesn't depend on.

import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import i18next from 'i18next';
import { I18nextProvider, initReactI18next } from 'react-i18next';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { en } from '@/app/locales/en';
import { zhCN } from '@/app/locales/zh-CN';
import { SsRateRow } from '@/features/users/user-detail-page';
import { ThemeProvider } from '@/shared/components/theme-provider';
import { ToasterProvider } from '@/shared/components/ui/toast';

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

interface MockResponse {
  status: number;
  body?: unknown;
}

interface FetchCall {
  url: string;
  init: RequestInit;
}

let calls: FetchCall[] = [];
const responses = new Map<string, MockResponse | MockResponse[]>();

function buildResponse(r: MockResponse): Response {
  const isJson = r.body !== undefined;
  const nullBodyStatus = r.status === 204 || r.status === 205 || r.status === 304;
  const body = nullBodyStatus ? null : (isJson ? JSON.stringify(r.body) : '');
  return new Response(body, {
    status: r.status,
    headers: isJson && !nullBodyStatus ? { 'Content-Type': 'application/json' } : {},
  });
}

function expectKey(method: string, path: string): string {
  return `${method.toUpperCase()} ${path}`;
}

beforeEach(() => {
  calls = [];
  responses.clear();
  vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = input instanceof Request ? input.url : String(input);
    const method = (init?.method ?? 'GET').toUpperCase();
    const stripped = url.replace(/^https?:\/\/[^/]+/, '');
    calls.push({ url: stripped, init: init ?? {} });
    const key = expectKey(method, stripped);
    const entry = responses.get(key);
    if (!entry) {
      throw new Error(`no mock for ${key}`);
    }
    if (Array.isArray(entry)) {
      const next: MockResponse = entry.shift() ?? { status: 500 };
      return buildResponse(next);
    }
    return buildResponse(entry);
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
});

function setResponse(method: string, path: string, ...rs: MockResponse[]) {
  const single = rs[0];
  responses.set(
    expectKey(method, path),
    rs.length === 1 && single ? single : rs,
  );
}

function renderRow(props: { userId?: string; disabled?: boolean } = {}) {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });
  return render(
    <I18nextProvider i18n={i18next}>
      <QueryClientProvider client={queryClient}>
        <ThemeProvider>
          <ToasterProvider>
            <SsRateRow
              userId={props.userId ?? 'u-1'}
              disabled={props.disabled ?? false}
            />
          </ToasterProvider>
        </ThemeProvider>
      </QueryClientProvider>
    </I18nextProvider>,
  );
}

const T = en.userDetail.shadowsocks;

describe('ssRateRow — UserDetailPage SS rate row', () => {
  it('renders the persisted rate from GET /ss/rate', async () => {
    setResponse('GET', '/api/users/u-1/ss/rate', { status: 200, body: { kbps: 2048 } });
    renderRow();

    await waitFor(() => {
      const input = screen.getByLabelText(T.ssRateInputAria) as HTMLInputElement;
      expect(input.value).toBe('2048');
    });
    // Display value mirrors the persisted kbps.
    expect(screen.getByText('2048')).toBeInTheDocument();
  });

  it('shows the "Unlimited (0)" sentinel when kbps=0', async () => {
    setResponse('GET', '/api/users/u-1/ss/rate', { status: 200, body: { kbps: 0 } });
    renderRow();

    await waitFor(() => {
      expect(screen.getByText(T.ssRateUnlimitedWithSentinel)).toBeInTheDocument();
    });
  });

  it('submits PUT { kbps: N } when Save is clicked with a valid value', async () => {
    setResponse('GET', '/api/users/u-1/ss/rate', { status: 200, body: { kbps: 0 } });
    setResponse('PUT', '/api/users/u-1/ss/rate', { status: 204 });
    renderRow();

    const input = await waitFor(() => {
      const el = screen.getByLabelText(T.ssRateInputAria) as HTMLInputElement;
      // Wait until the initial GET has populated the field (0 = unlimited).
      expect(el.value).toBe('0');
      return el;
    });

    fireEvent.change(input, { target: { value: '5000' } });
    const save = screen.getByRole('button', { name: T.ssRateSave });
    await waitFor(() => {
      expect((save as HTMLButtonElement).disabled).toBe(false);
    });
    fireEvent.click(save);

    await waitFor(() => {
      const put = calls.find(
        (c) => c.url === '/api/users/u-1/ss/rate'
          && (c.init.method ?? '').toUpperCase() === 'PUT',
      );
      expect(put).toBeDefined();
      expect(JSON.parse(String(put!.init.body))).toEqual({ kbps: 5000 });
    });
  });

  it('keeps Save disabled and shows a validation error when kbps > 1000000', async () => {
    setResponse('GET', '/api/users/u-1/ss/rate', { status: 200, body: { kbps: 100 } });
    renderRow();

    const input = await waitFor(() => {
      const el = screen.getByLabelText(T.ssRateInputAria) as HTMLInputElement;
      expect(el.value).toBe('100');
      return el;
    });

    fireEvent.change(input, { target: { value: '1500000' } });

    await screen.findByText(T.ssRateInvalidInput);
    expect((screen.getByRole('button', { name: T.ssRateSave }) as HTMLButtonElement).disabled)
      .toBe(true);

    // No PUT should have fired.
    expect(
      calls.find(
        (c) => c.url === '/api/users/u-1/ss/rate'
          && (c.init.method ?? '').toUpperCase() === 'PUT',
      ),
    ).toBeUndefined();
  });

  it('keeps Save disabled and shows a validation error for negative input', async () => {
    setResponse('GET', '/api/users/u-1/ss/rate', { status: 200, body: { kbps: 100 } });
    renderRow();

    const input = await waitFor(() => {
      const el = screen.getByLabelText(T.ssRateInputAria) as HTMLInputElement;
      expect(el.value).toBe('100');
      return el;
    });

    fireEvent.change(input, { target: { value: '-50' } });

    await screen.findByText(T.ssRateInvalidInput);
    expect((screen.getByRole('button', { name: T.ssRateSave }) as HTMLButtonElement).disabled)
      .toBe(true);

    expect(
      calls.find(
        (c) => c.url === '/api/users/u-1/ss/rate'
          && (c.init.method ?? '').toUpperCase() === 'PUT',
      ),
    ).toBeUndefined();
  });
});
