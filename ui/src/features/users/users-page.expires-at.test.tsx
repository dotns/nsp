// Snapshot-style guard for USR-001: the New User dialog must expose
// an `expires_at` date input with the i18n-driven label and helper
// text. Renders the page through the full app router so the dialog
// reaches its mounted state and the `useEffect` that resets toggles
// runs.

import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { createMemoryHistory, createRouter, RouterProvider } from '@tanstack/react-router';
import { fireEvent, render, screen } from '@testing-library/react';
import i18next from 'i18next';
import { I18nextProvider, initReactI18next } from 'react-i18next';
import { beforeAll, describe, expect, it } from 'vitest';
import { en } from '@/app/locales/en';
import { zhCN } from '@/app/locales/zh-CN';
import { routeTree } from '@/app/routeTree.gen';
import { ThemeProvider } from '@/shared/components/theme-provider';
import { ToasterProvider } from '@/shared/components/ui/toast';
import { queryKeys } from '@/shared/lib/query-keys';
import { authStore } from '@/shared/stores/auth';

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

async function renderApp(initialPath: string) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  queryClient.setQueryData(queryKeys.status, {
    version: 'test',
    deployment_mode: 'standalone',
    ss_enabled: false,
    wg_enabled: false,
    proxy_enabled: false,
  });
  const router = createRouter({
    routeTree,
    history: createMemoryHistory({ initialEntries: [initialPath] }),
    defaultPendingMs: 0,
  });
  const view = render(
    <I18nextProvider i18n={i18next}>
      <QueryClientProvider client={queryClient}>
        <ThemeProvider>
          <ToasterProvider>
            <RouterProvider router={router} />
          </ToasterProvider>
        </ThemeProvider>
      </QueryClientProvider>
    </I18nextProvider>,
  );
  await router.load();
  return { view, router };
}

describe('new-user dialog — expires_at field', () => {
  it('renders an HTML5 date input labelled by the expiry i18n key', async () => {
    authStore.set('test-token', Math.floor(Date.now() / 1000) + 3600);
    await renderApp('/users');
    fireEvent.click(await screen.findByRole('button', { name: en.users.newUser }));
    const input = await screen.findByLabelText(en.users.dialog.expiresAtLabel) as HTMLInputElement;
    expect(input.type).toBe('date');
    expect(input.value).toBe('');
    expect(screen.getByText(en.users.dialog.expiresAtHelp)).toBeInTheDocument();
  });
});
