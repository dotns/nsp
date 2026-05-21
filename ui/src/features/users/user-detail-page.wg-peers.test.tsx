// WG-002 S3: peer-collection card on the user detail page.
//
// These tests mount `WgPeerCard` directly with a `fetch` stub so we can
// assert what the page sends and how it reflects responses. The full
// route would drag in router state, ss/wg status queries, and the
// services API that the peer table itself doesn't depend on. The
// listing API (`GET /api/users/:id/wg/peers`) is the source of truth
// for table rows; mutations (`POST/DELETE/PATCH` plus `/rotate`) drive
// the rest.

import type { UserWgEnabled, WgPeer } from '@/shared/types';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import i18next from 'i18next';
import { I18nextProvider, initReactI18next } from 'react-i18next';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { en } from '@/app/locales/en';
import { zhCN } from '@/app/locales/zh-CN';
import { WgPeerCard } from '@/features/users/components/wg-peer-card';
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
const responses = new Map<string, MockResponse | MockResponse[] | 'pending'>();
let confirmSpy: ReturnType<typeof vi.spyOn>;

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
    const stripped = url.replace(/^https?:\/\/[^/]+/, '').split('?')[0]!;
    calls.push({ url: stripped, init: init ?? {} });
    const key = expectKey(method, stripped);
    const entry = responses.get(key);
    if (!entry) {
      throw new Error(`no mock for ${key}`);
    }
    if (entry === 'pending') {
      return new Promise<Response>(() => {});
    }
    if (Array.isArray(entry)) {
      const next: MockResponse | undefined = entry.shift();
      if (!next) {
        throw new Error(`mock array exhausted for ${key}`);
      }
      return buildResponse(next);
    }
    return buildResponse(entry);
  });
  confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
});

afterEach(() => {
  vi.unstubAllGlobals();
  confirmSpy.mockRestore();
});

function setResponse(method: string, path: string, ...rs: MockResponse[]) {
  const single = rs[0];
  responses.set(
    expectKey(method, path),
    rs.length === 1 && single ? single : rs,
  );
}

function setPendingResponse(method: string, path: string) {
  responses.set(expectKey(method, path), 'pending');
}

function buildPeer(overrides: Partial<WgPeer>): WgPeer {
  return {
    id: 'peer-1',
    user_id: 'u-1',
    name: 'alice',
    label: null,
    public_key: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
    allowed_ip: '10.0.0.2/32',
    endpoint: null,
    keepalive: null,
    has_psk: true,
    created_at: 1_700_000_000,
    updated_at: 1_700_000_000,
    rx_bytes: 0,
    tx_bytes: 0,
    last_handshake_secs: null,
    ...overrides,
  };
}

function buildPeerEnabled(peer: WgPeer): UserWgEnabled {
  return {
    user_id: peer.user_id ?? 'u-1',
    peer,
    secrets: { private_key: 'gen-priv', preshared_key: 'gen-psk' },
    pending: false,
  };
}

interface RenderProps {
  wgEnabled?: boolean;
  unavailable?: boolean;
  paused?: boolean;
}

function renderCard(props: RenderProps = {}) {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });
  const onPeerCreated = vi.fn();
  const onPeerRotated = vi.fn();
  const view = render(
    <I18nextProvider i18n={i18next}>
      <QueryClientProvider client={queryClient}>
        <ThemeProvider>
          <ToasterProvider>
            <WgPeerCard
              userId="u-1"
              wgEnabled={props.wgEnabled ?? true}
              unavailable={props.unavailable ?? false}
              paused={props.paused ?? false}
              onPeerCreated={onPeerCreated}
              onPeerRotated={onPeerRotated}
            />
          </ToasterProvider>
        </ThemeProvider>
      </QueryClientProvider>
    </I18nextProvider>,
  );
  return { ...view, onPeerCreated, onPeerRotated };
}

const T = en.userDetail.wireguard.peers;

describe('wgPeerCard — 0 peers empty state', () => {
  it('shows the "no peers" message when the API returns []', async () => {
    setResponse('GET', '/api/users/u-1/wg/peers', { status: 200, body: [] });
    renderCard();
    await screen.findByTestId('wg-peers-empty');
    expect(screen.getByText(T.noPeers)).toBeInTheDocument();
    expect(screen.queryByTestId('wg-peers-table')).toBeNull();
  });
});

describe('wgPeerCard — rendering peers', () => {
  it('disable_wg_switch_is_blocked_while_peers_load', () => {
    setPendingResponse('GET', '/api/users/u-1/wg/peers');

    renderCard();

    const toggle = screen.getByLabelText('Toggle WireGuard');
    expect(toggle).toHaveAttribute('aria-disabled', 'true');
    expect(toggle).toHaveAttribute('data-disabled');
    fireEvent.click(toggle);
    expect(confirmSpy).not.toHaveBeenCalled();
  });

  it('disable_wg_confirm_uses_loaded_peer_count', async () => {
    const peerA = buildPeer({ id: 'peer-a', allowed_ip: '10.0.0.2/32' });
    const peerB = buildPeer({
      id: 'peer-b',
      allowed_ip: '10.0.0.3/32',
      created_at: 1_700_000_100,
    });
    setResponse('GET', '/api/users/u-1/wg/peers', { status: 200, body: [peerA, peerB] });
    setResponse('GET', '/api/users/u-1/wg/peers/peer-a/rate', {
      status: 200,
      body: { kbps: 0 },
    });
    setResponse('GET', '/api/users/u-1/wg/peers/peer-b/rate', {
      status: 200,
      body: { kbps: 0 },
    });
    setResponse('DELETE', '/api/users/u-1/wg', { status: 200, body: { pending: false } });

    renderCard();
    await screen.findByTestId('wg-peer-row-peer-a');

    fireEvent.click(screen.getByLabelText('Toggle WireGuard'));

    expect(confirmSpy).toHaveBeenCalledWith(
      en.userDetail.wireguard.confirmDisableWithCount.replace('{{count}}', '2'),
    );
    await waitFor(() => {
      expect(
        calls.find(
          (c) => c.url === '/api/users/u-1/wg'
            && (c.init.method ?? '').toUpperCase() === 'DELETE',
        ),
      ).toBeDefined();
    });
  });

  it('renders rows in created_at ascending order with CJK + null labels', async () => {
    const phone = buildPeer({
      id: 'peer-phone',
      label: '手机',
      allowed_ip: '10.0.0.2/32',
      created_at: 1_700_000_000,
    });
    const laptop = buildPeer({
      id: 'peer-laptop',
      label: 'laptop',
      allowed_ip: '10.0.0.3/32',
      created_at: 1_700_000_100,
    });
    const unlabeled = buildPeer({
      id: 'peer-unlabeled',
      label: null,
      allowed_ip: '10.0.0.4/32',
      created_at: 1_700_000_200,
    });
    // Server returns creation order; we re-sort defensively in the card.
    setResponse('GET', '/api/users/u-1/wg/peers', {
      status: 200,
      body: [unlabeled, phone, laptop],
    });
    // Per-peer rate queries fire for each row.
    setResponse('GET', '/api/users/u-1/wg/peers/peer-phone/rate', {
      status: 200,
      body: { kbps: 0 },
    });
    setResponse('GET', '/api/users/u-1/wg/peers/peer-laptop/rate', {
      status: 200,
      body: { kbps: 0 },
    });
    setResponse('GET', '/api/users/u-1/wg/peers/peer-unlabeled/rate', {
      status: 200,
      body: { kbps: 0 },
    });

    renderCard();

    await screen.findByTestId('wg-peers-table');
    const rows = screen.getAllByTestId(/^wg-peer-row-/);
    expect(rows.map((r) => r.dataset.testid)).toEqual([
      'wg-peer-row-peer-phone',
      'wg-peer-row-peer-laptop',
      'wg-peer-row-peer-unlabeled',
    ]);
    expect(within(rows[0]!).getByTestId('wg-peer-label').textContent).toBe('手机');
    expect(within(rows[1]!).getByTestId('wg-peer-label').textContent).toBe('laptop');
    expect(within(rows[2]!).getByTestId('wg-peer-label').textContent).toBe(T.emptyLabel);
  });
});

describe('wgPeerCard — add device', () => {
  it('opens the dialog, POSTs with the label, and fires onPeerCreated', async () => {
    setResponse('GET', '/api/users/u-1/wg/peers', { status: 200, body: [] });
    const created = buildPeer({ id: 'peer-new', label: 'phone' });
    setResponse('POST', '/api/users/u-1/wg/peers', {
      status: 201,
      body: buildPeerEnabled(created),
    });

    const { onPeerCreated } = renderCard();
    await screen.findByTestId('wg-peers-empty');

    fireEvent.click(screen.getByRole('button', { name: T.addDevice }));
    await screen.findByTestId('wg-add-device-dialog');

    fireEvent.change(screen.getByLabelText(T.labelInputAria), { target: { value: 'phone' } });
    fireEvent.click(screen.getByRole('button', { name: T.addDialogSubmit }));

    await waitFor(() => {
      const post = calls.find(
        (c) => c.url === '/api/users/u-1/wg/peers'
          && (c.init.method ?? '').toUpperCase() === 'POST',
      );
      expect(post).toBeDefined();
      expect(JSON.parse(String(post!.init.body))).toEqual({ label: 'phone' });
    });
    await waitFor(() => {
      expect(onPeerCreated).toHaveBeenCalledTimes(1);
    });
    expect(onPeerCreated).toHaveBeenCalledWith(buildPeerEnabled(created));
  });

  it('shows the configured cap when POST returns 409 wg-max-peers-exceeded {cap:5}', async () => {
    setResponse('GET', '/api/users/u-1/wg/peers', { status: 200, body: [] });
    setResponse('POST', '/api/users/u-1/wg/peers', {
      status: 409,
      body: { code: 'wg-max-peers-exceeded', cap: 5 },
    });

    const { onPeerCreated } = renderCard();
    await screen.findByTestId('wg-peers-empty');

    fireEvent.click(screen.getByRole('button', { name: T.addDevice }));
    await screen.findByTestId('wg-add-device-dialog');
    fireEvent.click(screen.getByRole('button', { name: T.addDialogSubmit }));

    await waitFor(() => {
      expect(
        calls.find(
          (c) => c.url === '/api/users/u-1/wg/peers'
            && (c.init.method ?? '').toUpperCase() === 'POST',
        ),
      ).toBeDefined();
    });
    // Toast surfaces the cap value pulled from the error body.
    await waitFor(() => {
      const capMessage = T.capExceededWithCount.replace('{{cap}}', '5');
      expect(document.body.textContent).toContain(capMessage);
    });
    expect(onPeerCreated).not.toHaveBeenCalled();
  });
});

describe('wgPeerCard — delete peer', () => {
  it('confirms then DELETEs and removes the row from the table on refetch', async () => {
    const peerA = buildPeer({ id: 'peer-a', allowed_ip: '10.0.0.2/32' });
    const peerB = buildPeer({
      id: 'peer-b',
      allowed_ip: '10.0.0.3/32',
      created_at: 1_700_000_100,
    });
    setResponse('GET', '/api/users/u-1/wg/peers', { status: 200, body: [peerA, peerB] });
    setResponse('GET', '/api/users/u-1/wg/peers/peer-a/rate', {
      status: 200,
      body: { kbps: 0 },
    });
    setResponse('GET', '/api/users/u-1/wg/peers/peer-b/rate', {
      status: 200,
      body: { kbps: 0 },
    });
    setResponse('DELETE', '/api/users/u-1/wg/peers/peer-a', { status: 204 });

    renderCard();
    await screen.findByTestId('wg-peer-row-peer-a');

    // Swap the listing mock so the refetch after DELETE sees the new state.
    setResponse('GET', '/api/users/u-1/wg/peers', { status: 200, body: [peerB] });

    const rowA = screen.getByTestId('wg-peer-row-peer-a');
    fireEvent.click(within(rowA).getByRole('button', { name: T.delete }));
    expect(confirmSpy).toHaveBeenCalled();

    await waitFor(() => {
      expect(
        calls.find(
          (c) => c.url === '/api/users/u-1/wg/peers/peer-a'
            && (c.init.method ?? '').toUpperCase() === 'DELETE',
        ),
      ).toBeDefined();
    });
    await waitFor(
      () => {
        expect(screen.queryByTestId('wg-peer-row-peer-a')).toBeNull();
      },
      { timeout: 3000 },
    );
    expect(screen.getByTestId('wg-peer-row-peer-b')).toBeInTheDocument();
  });

  it('shows the empty state after deleting the last peer', async () => {
    const peerA = buildPeer({ id: 'peer-a' });
    setResponse('GET', '/api/users/u-1/wg/peers', { status: 200, body: [peerA] });
    setResponse('GET', '/api/users/u-1/wg/peers/peer-a/rate', {
      status: 200,
      body: { kbps: 0 },
    });
    setResponse('DELETE', '/api/users/u-1/wg/peers/peer-a', { status: 204 });

    renderCard();
    await screen.findByTestId('wg-peer-row-peer-a');

    // Refetch after delete sees an empty list.
    setResponse('GET', '/api/users/u-1/wg/peers', { status: 200, body: [] });

    const row = screen.getByTestId('wg-peer-row-peer-a');
    fireEvent.click(within(row).getByRole('button', { name: T.delete }));

    await waitFor(
      () => {
        expect(screen.queryByTestId('wg-peer-row-peer-a')).toBeNull();
      },
      { timeout: 3000 },
    );
    await screen.findByTestId('wg-peers-empty');
  });
});

describe('wgPeerCard — rotate peer', () => {
  it('rotates via POST /:peerId/rotate and fires onPeerRotated with the response', async () => {
    const peer = buildPeer({ id: 'peer-r', allowed_ip: '10.0.0.5/32' });
    setResponse('GET', '/api/users/u-1/wg/peers', {
      status: 200,
      body: [peer],
    });
    setResponse('GET', '/api/users/u-1/wg/peers/peer-r/rate', {
      status: 200,
      body: { kbps: 0 },
    });
    const rotated = buildPeer({
      id: 'peer-r',
      public_key: 'ROTATEDROTATEDROTATEDROTATEDROTATEDROTATED=',
      allowed_ip: '10.0.0.5/32',
    });
    setResponse('POST', '/api/users/u-1/wg/peers/peer-r/rotate', {
      status: 200,
      body: buildPeerEnabled(rotated),
    });

    const { onPeerRotated } = renderCard();
    await screen.findByTestId('wg-peer-row-peer-r');

    const row = screen.getByTestId('wg-peer-row-peer-r');
    fireEvent.click(within(row).getByRole('button', { name: new RegExp(T.rotate) }));

    await waitFor(() => {
      expect(
        calls.find(
          (c) => c.url === '/api/users/u-1/wg/peers/peer-r/rotate'
            && (c.init.method ?? '').toUpperCase() === 'POST',
        ),
      ).toBeDefined();
    });
    await waitFor(() => {
      expect(onPeerRotated).toHaveBeenCalledTimes(1);
    });
    expect(onPeerRotated).toHaveBeenCalledWith(buildPeerEnabled(rotated));
  });
});

describe('wgPeerCard — edit label', () => {
  it('sends PATCH and the row reflects the new label on refetch', async () => {
    const peer = buildPeer({ id: 'peer-l', label: null, allowed_ip: '10.0.0.6/32' });
    setResponse('GET', '/api/users/u-1/wg/peers', { status: 200, body: [peer] });
    setResponse('GET', '/api/users/u-1/wg/peers/peer-l/rate', {
      status: 200,
      body: { kbps: 0 },
    });
    setResponse('PATCH', '/api/users/u-1/wg/peers/peer-l', { status: 204 });

    renderCard();
    await screen.findByTestId('wg-peer-row-peer-l');

    // Refetch after PATCH must show the new label.
    setResponse('GET', '/api/users/u-1/wg/peers', {
      status: 200,
      body: [{ ...peer, label: 'tablet' }],
    });

    const row = screen.getByTestId('wg-peer-row-peer-l');
    fireEvent.click(within(row).getByRole('button', { name: T.edit }));
    // After entering edit mode the row has two "Save" buttons (label
    // save + rate save). Resolve to the label save by anchoring inside
    // the label cell.
    const labelInput = within(row).getByLabelText(T.labelInputAria);
    fireEvent.change(labelInput, { target: { value: 'tablet' } });
    const labelCell = labelInput.closest('td')!;
    fireEvent.click(within(labelCell).getByRole('button', { name: T.save }));

    await waitFor(() => {
      const patch = calls.find(
        (c) => c.url === '/api/users/u-1/wg/peers/peer-l'
          && (c.init.method ?? '').toUpperCase() === 'PATCH',
      );
      expect(patch).toBeDefined();
      expect(JSON.parse(String(patch!.init.body))).toEqual({ label: 'tablet' });
    });
    await waitFor(
      () => {
        expect(within(row).getByTestId('wg-peer-label').textContent).toBe('tablet');
      },
      { timeout: 3000 },
    );
  });
});

describe('wgPeerCard — per-peer rate', () => {
  it('sends PUT with the new kbps for the target peer only', async () => {
    const peerA = buildPeer({ id: 'peer-a', allowed_ip: '10.0.0.2/32' });
    const peerB = buildPeer({
      id: 'peer-b',
      allowed_ip: '10.0.0.3/32',
      created_at: 1_700_000_100,
    });
    setResponse('GET', '/api/users/u-1/wg/peers', {
      status: 200,
      body: [peerA, peerB],
    });
    setResponse('GET', '/api/users/u-1/wg/peers/peer-a/rate', {
      status: 200,
      body: { kbps: 0 },
    });
    setResponse('GET', '/api/users/u-1/wg/peers/peer-b/rate', {
      status: 200,
      body: { kbps: 0 },
    });
    setResponse('PUT', '/api/users/u-1/wg/peers/peer-a/rate', { status: 204 });

    renderCard();
    await screen.findByTestId('wg-peer-row-peer-a');

    const rowA = screen.getByTestId('wg-peer-row-peer-a');
    const input = within(rowA).getByLabelText(T.peerRateInputAria) as HTMLInputElement;
    await waitFor(() => {
      expect(input.value).toBe('0');
    });
    fireEvent.change(input, { target: { value: '4096' } });
    fireEvent.click(within(rowA).getByRole('button', { name: T.save }));

    await waitFor(() => {
      const put = calls.find(
        (c) => c.url === '/api/users/u-1/wg/peers/peer-a/rate'
          && (c.init.method ?? '').toUpperCase() === 'PUT',
      );
      expect(put).toBeDefined();
      expect(JSON.parse(String(put!.init.body))).toEqual({ kbps: 4096 });
    });
    // Sibling peer's rate must not have been touched.
    expect(
      calls.find(
        (c) => c.url === '/api/users/u-1/wg/peers/peer-b/rate'
          && (c.init.method ?? '').toUpperCase() === 'PUT',
      ),
    ).toBeUndefined();
  });

  it('keeps Save disabled and shows the validation hint when kbps > 1000000', async () => {
    const peer = buildPeer({ id: 'peer-v' });
    setResponse('GET', '/api/users/u-1/wg/peers', { status: 200, body: [peer] });
    setResponse('GET', '/api/users/u-1/wg/peers/peer-v/rate', {
      status: 200,
      body: { kbps: 100 },
    });

    renderCard();
    await screen.findByTestId('wg-peer-row-peer-v');
    const row = screen.getByTestId('wg-peer-row-peer-v');
    const input = within(row).getByLabelText(T.peerRateInputAria) as HTMLInputElement;
    await waitFor(() => {
      expect(input.value).toBe('100');
    });

    fireEvent.change(input, { target: { value: '2000000' } });
    await within(row).findByText(T.peerRateInvalid);
    expect(
      (within(row).getByRole('button', { name: T.save }) as HTMLButtonElement).disabled,
    ).toBe(true);
    expect(
      calls.find(
        (c) => c.url === '/api/users/u-1/wg/peers/peer-v/rate'
          && (c.init.method ?? '').toUpperCase() === 'PUT',
      ),
    ).toBeUndefined();
  });
});
