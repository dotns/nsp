// QUIC obfuscation sub-panel on each WG peer row.
//
// Mounts `WgPeerCard` directly with a `fetch` stub — same pattern as
// `user-detail-page.wg-peers.test.tsx`. Covers enable / disable /
// rotate, the one-shot PSK reveal, the `<client-private-key>`
// substitution prompt for both profile download + QR PNG, and confirms
// the PSK does not linger in the DOM after the reveal sheet closes.

import type { UserWgPeerTunnelEnabled, WgPeer, WgQuicProfile } from '@/shared/types';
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
let createObjectUrlSpy: ReturnType<typeof vi.spyOn>;
let revokeObjectUrlSpy: ReturnType<typeof vi.spyOn>;
let downloadedFiles: Array<{ name: string }> = [];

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
  downloadedFiles = [];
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

  // The PSK reveal flow + the profile download flow both touch
  // URL.createObjectURL. jsdom doesn't ship one, and the SUT also
  // expects URL.revokeObjectURL to be present. We stub them both so
  // assertions on triggered downloads work and the SUT can clean up.
  let counter = 0;
  createObjectUrlSpy = vi
    .spyOn(URL, 'createObjectURL')
    .mockImplementation(() => `blob:mock/${++counter}`);
  revokeObjectUrlSpy = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {});

  // Capture `<a download>` clicks so the test can assert that a
  // download was triggered without a real browser save dialog.
  const origCreateElement = document.createElement.bind(document);
  vi.spyOn(document, 'createElement').mockImplementation((tag: string) => {
    const el = origCreateElement(tag);
    if (tag === 'a') {
      const anchor = el as HTMLAnchorElement;
      const origClick = anchor.click.bind(anchor);
      anchor.click = () => {
        if (anchor.download)
          downloadedFiles.push({ name: anchor.download });
        origClick();
      };
    }
    return el;
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
  confirmSpy.mockRestore();
  createObjectUrlSpy.mockRestore();
  revokeObjectUrlSpy.mockRestore();
  vi.restoreAllMocks();
});

function setResponse(method: string, path: string, ...rs: MockResponse[]) {
  const single = rs[0];
  responses.set(
    expectKey(method, path),
    rs.length === 1 && single ? single : rs,
  );
}

function buildPeer(overrides: Partial<WgPeer>): WgPeer {
  return {
    id: 'peer-q',
    user_id: 'u-1',
    name: 'alice',
    label: 'laptop',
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
    tunnel_enabled: false,
    ...overrides,
  };
}

function buildProfile(overrides: Partial<WgQuicProfile> = {}): WgQuicProfile {
  return {
    endpoint: 'nsp.example.com:443',
    sni: 'nsp.example.com',
    alpn: 'nspwg/1',
    pin: 'deadbeef',
    mode: 'auto',
    local: '127.0.0.1:51820',
    wg_quick:
      '[Interface]\nPrivateKey = <client-private-key>\nAddress = 10.0.0.2/32\nMTU = 1280\n\n[Peer]\nEndpoint = 127.0.0.1:51820\n',
    ...overrides,
  };
}

function buildTunnelEnabled(overrides: Partial<UserWgPeerTunnelEnabled> = {}): UserWgPeerTunnelEnabled {
  return {
    psk: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
    profile: buildProfile(),
    ...overrides,
  };
}

function renderCard(initialPeers: WgPeer[] = []) {
  setResponse('GET', '/api/users/u-1/wg/peers', { status: 200, body: initialPeers });
  for (const p of initialPeers) {
    setResponse('GET', `/api/users/u-1/wg/peers/${p.id}/rate`, {
      status: 200,
      body: { kbps: 0 },
    });
  }
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });
  const view = render(
    <I18nextProvider i18n={i18next}>
      <QueryClientProvider client={queryClient}>
        <ThemeProvider>
          <ToasterProvider>
            <WgPeerCard
              userId="u-1"
              wgEnabled={true}
              unavailable={false}
              paused={false}
              onPeerCreated={vi.fn()}
              onPeerRotated={vi.fn()}
            />
          </ToasterProvider>
        </ThemeProvider>
      </QueryClientProvider>
    </I18nextProvider>,
  );
  return { ...view, queryClient };
}

const TUNNEL_KEYS = en.userDetail.wireguard.peers.tunnel;
const VALID_PRIV_KEY = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const URL_SAFE_PRIV_KEY = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA-=';

describe('quic tunnel — disabled state', () => {
  it('renders the toggle only and no profile actions when tunnel_enabled is false', async () => {
    renderCard([buildPeer({})]);

    await screen.findByTestId('quic-tunnel-section-peer-q');
    const section = screen.getByTestId('quic-tunnel-section-peer-q');
    expect(within(section).getByText(TUNNEL_KEYS.disabled)).toBeInTheDocument();
    // Disabled state must NOT show a download / rotate button.
    expect(
      within(section).queryByRole('button', { name: new RegExp(TUNNEL_KEYS.rotate) }),
    ).toBeNull();
    expect(
      within(section).queryByRole('button', { name: TUNNEL_KEYS.downloadProfile }),
    ).toBeNull();
  });
});

describe('quic tunnel — enable flow', () => {
  it('drops PSK from all reachable state after SecretReveal closes', async () => {
    const peer = buildPeer({ tunnel_enabled: false });
    const enabled = buildTunnelEnabled();
    const { queryClient } = renderCard([peer]);

    setResponse('POST', '/api/users/u-1/wg/peers/peer-q/tunnel', {
      status: 201,
      body: enabled,
    });
    // After invalidation the next refetch must report the peer as
    // tunnel-enabled so the rest of the panel lights up.
    setResponse(
      'GET',
      '/api/users/u-1/wg/peers',
      { status: 200, body: [{ ...peer, tunnel_enabled: true }] },
    );
    setResponse('GET', '/api/users/u-1/wg/peers/peer-q/profile', {
      status: 200,
      body: buildProfile(),
    });

    await screen.findByTestId('quic-tunnel-section-peer-q');
    const section = screen.getByTestId('quic-tunnel-section-peer-q');
    const toggle = within(section).getByRole('switch');
    fireEvent.click(toggle);

    await waitFor(() => {
      const post = calls.find(
        (c) => c.url === '/api/users/u-1/wg/peers/peer-q/tunnel'
          && (c.init.method ?? '').toUpperCase() === 'POST',
      );
      expect(post).toBeDefined();
    });

    // PSK reveal sheet pops up exactly once.
    await screen.findByText(TUNNEL_KEYS.pskLabel);
    expect(document.body.textContent).toContain(enabled.psk);

    // Close the reveal sheet via the "I have saved a copy" button.
    fireEvent.click(screen.getByRole('button', { name: en.common.secretReveal.done }));
    await waitFor(() => {
      expect(document.body.textContent).not.toContain(enabled.psk);
    });
    expect(
      queryClient
        .getMutationCache()
        .getAll()
        .some((mutation) => {
          const data = mutation.state.data;
          return typeof data === 'object'
            && data !== null
            && 'psk' in data
            && (data as { psk?: unknown }).psk === enabled.psk;
        }),
    ).toBe(false);
  });
});

describe('quic tunnel — profile download with <client-private-key> substitution', () => {
  it('prompts for the peer private key, validates base64, then writes the JSON download', async () => {
    const peer = buildPeer({ tunnel_enabled: true });
    renderCard([peer]);

    setResponse('GET', '/api/users/u-1/wg/peers/peer-q/profile', {
      status: 200,
      body: buildProfile(),
    });

    const section = await screen.findByTestId('quic-tunnel-section-peer-q');
    // Wait for the profile to load — the download button is disabled
    // while `useUserWgPeerProfileQuery` is in-flight.
    await waitFor(() => {
      expect(
        (within(section).getByRole('button', {
          name: TUNNEL_KEYS.downloadProfile,
        }) as HTMLButtonElement).disabled,
      ).toBe(false);
    });

    fireEvent.click(within(section).getByRole('button', { name: TUNNEL_KEYS.downloadProfile }));

    // Substitution prompt shows up before the download fires.
    await screen.findByTestId('quic-tunnel-pk-prompt');

    // Invalid input keeps Substitute disabled.
    const promptDialog = screen.getByTestId('quic-tunnel-pk-prompt');
    fireEvent.change(within(promptDialog).getByLabelText(TUNNEL_KEYS.clientPrivateKeyLabel), {
      target: { value: 'not-a-valid-key' },
    });
    expect(
      (within(promptDialog).getByRole('button', { name: TUNNEL_KEYS.substitute }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
    expect(within(promptDialog).getByText(TUNNEL_KEYS.clientPrivateKeyInvalid)).toBeInTheDocument();

    // URL-safe base64 is not accepted by wg-quick's PrivateKey field.
    fireEvent.change(within(promptDialog).getByLabelText(TUNNEL_KEYS.clientPrivateKeyLabel), {
      target: { value: URL_SAFE_PRIV_KEY },
    });
    expect(
      (within(promptDialog).getByRole('button', { name: TUNNEL_KEYS.substitute }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
    expect(within(promptDialog).getByText(TUNNEL_KEYS.clientPrivateKeyInvalid)).toBeInTheDocument();

    // A decoded 32-byte standard-base64 key unlocks the action.
    fireEvent.change(within(promptDialog).getByLabelText(TUNNEL_KEYS.clientPrivateKeyLabel), {
      target: { value: VALID_PRIV_KEY },
    });
    fireEvent.click(within(promptDialog).getByRole('button', { name: TUNNEL_KEYS.substitute }));

    await waitFor(() => {
      expect(downloadedFiles).toHaveLength(1);
      expect(downloadedFiles[0]!.name).toMatch(/^nsp-quic-tun-.*\.json$/);
    });
  });
});

describe('quic tunnel — QR PNG preview', () => {
  it('opens the preview modal with a locally rendered QR after substitution', async () => {
    const peer = buildPeer({ tunnel_enabled: true });
    renderCard([peer]);

    setResponse('GET', '/api/users/u-1/wg/peers/peer-q/profile', {
      status: 200,
      body: buildProfile(),
    });

    const section = await screen.findByTestId('quic-tunnel-section-peer-q');
    await waitFor(() => {
      expect(
        (within(section).getByRole('button', {
          name: TUNNEL_KEYS.downloadQr,
        }) as HTMLButtonElement).disabled,
      ).toBe(false);
    });
    fireEvent.click(within(section).getByRole('button', { name: TUNNEL_KEYS.downloadQr }));

    await screen.findByTestId('quic-tunnel-pk-prompt');
    fireEvent.change(screen.getByLabelText(TUNNEL_KEYS.clientPrivateKeyLabel), {
      target: { value: VALID_PRIV_KEY },
    });
    fireEvent.click(screen.getByRole('button', { name: TUNNEL_KEYS.substitute }));

    const img = await screen.findByTestId('quic-tunnel-qr-img');
    expect((img as HTMLImageElement).src).toMatch(/^data:image\/png;base64,/);
  });
});

describe('quic tunnel — disable flow', () => {
  it('confirms then DELETEs and the section reflects the disabled state on refetch', async () => {
    const peer = buildPeer({ tunnel_enabled: true });
    renderCard([peer]);

    setResponse('GET', '/api/users/u-1/wg/peers/peer-q/profile', {
      status: 200,
      body: buildProfile(),
    });
    setResponse('DELETE', '/api/users/u-1/wg/peers/peer-q/tunnel', { status: 204 });

    const section = await screen.findByTestId('quic-tunnel-section-peer-q');
    // After invalidation the next refetch should report the peer with
    // tunnel_enabled = false.
    setResponse(
      'GET',
      '/api/users/u-1/wg/peers',
      { status: 200, body: [{ ...peer, tunnel_enabled: false }] },
    );
    fireEvent.click(within(section).getByRole('button', { name: TUNNEL_KEYS.disable }));
    expect(confirmSpy).toHaveBeenCalled();

    await waitFor(() => {
      expect(
        calls.find(
          (c) => c.url === '/api/users/u-1/wg/peers/peer-q/tunnel'
            && (c.init.method ?? '').toUpperCase() === 'DELETE',
        ),
      ).toBeDefined();
    });
    await waitFor(
      () => {
        expect(
          screen.getByTestId('quic-tunnel-section-peer-q').textContent ?? '',
        ).toContain(TUNNEL_KEYS.disabled);
      },
      { timeout: 3000 },
    );
  });
});

describe('quic tunnel — rotate flow', () => {
  it('posts to /rotate and surfaces a fresh PSK in the reveal sheet', async () => {
    const peer = buildPeer({ tunnel_enabled: true });
    renderCard([peer]);

    setResponse('GET', '/api/users/u-1/wg/peers/peer-q/profile', {
      status: 200,
      body: buildProfile(),
    });
    const rotated = buildTunnelEnabled({ psk: 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=' });
    setResponse('POST', '/api/users/u-1/wg/peers/peer-q/tunnel/rotate', {
      status: 200,
      body: rotated,
    });

    const section = await screen.findByTestId('quic-tunnel-section-peer-q');
    fireEvent.click(within(section).getByRole('button', { name: new RegExp(TUNNEL_KEYS.rotate) }));

    await waitFor(() => {
      expect(
        calls.find(
          (c) => c.url === '/api/users/u-1/wg/peers/peer-q/tunnel/rotate'
            && (c.init.method ?? '').toUpperCase() === 'POST',
        ),
      ).toBeDefined();
    });
    await waitFor(() => {
      expect(document.body.textContent).toContain(rotated.psk);
    });
  });
});
