// SS-001 P7: per-user Shadowsocks port row inside UserDetailPage.
//
// These tests mount `SsPortRow` directly. The full route would drag in
// `useParams`, `useUsersQuery`, and the protocol-status queries that
// the SS port flow itself doesn't depend on; the row only consumes
// the slots list + the configured default port, plus the two new
// mutations. We stub `fetch` so we can assert what the row sends and
// what it does with the responses.

import type { SsSlot } from '@/shared/types';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import i18next from 'i18next';
import { I18nextProvider, initReactI18next } from 'react-i18next';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { en } from '@/app/locales/en';
import { zhCN } from '@/app/locales/zh-CN';
import { SsPortRow } from '@/features/users/user-detail-page';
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
  // The Fetch spec forbids a body on 204/205/304 — the Response
  // constructor in jsdom enforces it and throws otherwise. Pass `null`
  // for those statuses so the mock matches what a real server would
  // send (e.g., our PUT /api/users/:id/ss/port → 204 No Content).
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

function renderRow(props: {
  slots: SsSlot[] | null;
  defaultPort: number | null;
  userName?: string;
  userId?: string;
  disabled?: boolean;
}) {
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
            <SsPortRow
              userId={props.userId ?? 'u-1'}
              userName={props.userName ?? 'alice'}
              slots={props.slots}
              defaultPort={props.defaultPort}
              disabled={props.disabled ?? false}
            />
          </ToasterProvider>
        </ThemeProvider>
      </QueryClientProvider>
    </I18nextProvider>,
  );
}

const T = en.userDetail.shadowsocks;

describe('ssPortRow — UserDetailPage SS port row', () => {
  it('defaults to read-only when the user has no port override', () => {
    renderRow({
      slots: [{ port: 4433, users: ['alice'] }],
      defaultPort: 4433,
    });

    expect(
      screen.getByText(T.ssPortDefaultWithValue.replace('{{port}}', '4433')),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: T.ssPortOverride })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: T.ssPortSave })).toBeNull();
  });

  it('enters the editor on Override click', () => {
    renderRow({
      slots: [{ port: 4433, users: ['alice'] }],
      defaultPort: 4433,
    });

    fireEvent.click(screen.getByRole('button', { name: T.ssPortOverride }));

    expect(screen.getByRole('button', { name: T.ssPortTestBind })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: T.ssPortSave })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: T.ssPortCancel })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: T.ssPortClear })).toBeInTheDocument();
    expect(screen.getByLabelText(T.ssPortInputAria)).toBeInTheDocument();
  });

  it('enables Save after a successful preflight against the same port', async () => {
    setResponse('POST', '/api/ss/users/u-1/port-preflight', { status: 200, body: { ok: true } });
    renderRow({
      slots: [{ port: 4433, users: ['alice'] }],
      defaultPort: 4433,
    });

    fireEvent.click(screen.getByRole('button', { name: T.ssPortOverride }));
    fireEvent.change(screen.getByLabelText(T.ssPortInputAria), { target: { value: '4500' } });
    expect((screen.getByRole('button', { name: T.ssPortSave }) as HTMLButtonElement).disabled)
      .toBe(true);

    fireEvent.click(screen.getByRole('button', { name: T.ssPortTestBind }));
    await screen.findByText(T.ssPortPreflightOk);
    await waitFor(() => {
      expect((screen.getByRole('button', { name: T.ssPortSave }) as HTMLButtonElement).disabled)
        .toBe(false);
    });

    // The probe must hit the preflight route with the entered port.
    const sent = calls.find(
      (c) => c.url === '/api/ss/users/u-1/port-preflight'
        && (c.init.method ?? 'GET').toUpperCase() === 'POST',
    );
    expect(sent).toBeDefined();
    expect(JSON.parse(String(sent!.init.body))).toEqual({ port: 4500 });
  });

  it('keeps Save disabled and shows a conflict message when preflight returns 409', async () => {
    setResponse('POST', '/api/ss/users/u-1/port-preflight', {
      status: 409,
      body: { error: 'port already in use' },
    });
    renderRow({
      slots: [{ port: 4433, users: ['alice'] }],
      defaultPort: 4433,
    });

    fireEvent.click(screen.getByRole('button', { name: T.ssPortOverride }));
    fireEvent.change(screen.getByLabelText(T.ssPortInputAria), { target: { value: '4500' } });
    fireEvent.click(screen.getByRole('button', { name: T.ssPortTestBind }));

    await screen.findByText(T.ssPortPreflightConflict);
    expect((screen.getByRole('button', { name: T.ssPortSave }) as HTMLButtonElement).disabled)
      .toBe(true);
  });

  it('save PUTs the new port and closes the editor on 204', async () => {
    setResponse('POST', '/api/ss/users/u-1/port-preflight', { status: 200, body: { ok: true } });
    setResponse('PUT', '/api/users/u-1/ss/port', { status: 204 });
    renderRow({
      slots: [{ port: 4433, users: ['alice'] }],
      defaultPort: 4433,
    });

    fireEvent.click(screen.getByRole('button', { name: T.ssPortOverride }));
    fireEvent.change(screen.getByLabelText(T.ssPortInputAria), { target: { value: '4500' } });
    fireEvent.click(screen.getByRole('button', { name: T.ssPortTestBind }));
    await screen.findByText(T.ssPortPreflightOk);
    await waitFor(() => {
      expect((screen.getByRole('button', { name: T.ssPortSave }) as HTMLButtonElement).disabled)
        .toBe(false);
    });

    fireEvent.click(screen.getByRole('button', { name: T.ssPortSave }));

    await waitFor(() => {
      expect(screen.queryByRole('button', { name: T.ssPortSave })).toBeNull();
    });
    const put = calls.find(
      (c) => c.url === '/api/users/u-1/ss/port'
        && (c.init.method ?? '').toUpperCase() === 'PUT',
    );
    expect(put).toBeDefined();
    expect(JSON.parse(String(put!.init.body))).toEqual({ port: 4500 });
    expect(screen.getByRole('button', { name: T.ssPortOverride })).toBeInTheDocument();
  });

  it('clear PUTs port=null without running preflight', async () => {
    setResponse('PUT', '/api/users/u-1/ss/port', { status: 204 });
    renderRow({
      slots: [{ port: 4500, users: ['alice'] }],
      defaultPort: 4433,
    });

    fireEvent.click(screen.getByRole('button', { name: T.ssPortOverride }));
    fireEvent.click(screen.getByRole('button', { name: T.ssPortClear }));

    await waitFor(() => {
      expect(screen.queryByRole('button', { name: T.ssPortClear })).toBeNull();
    });
    const put = calls.find(
      (c) => c.url === '/api/users/u-1/ss/port'
        && (c.init.method ?? '').toUpperCase() === 'PUT',
    );
    expect(put).toBeDefined();
    expect(JSON.parse(String(put!.init.body))).toEqual({ port: null });
    // No preflight request should have fired.
    expect(
      calls.find((c) => c.url.endsWith('/port-preflight')),
    ).toBeUndefined();
  });
});
