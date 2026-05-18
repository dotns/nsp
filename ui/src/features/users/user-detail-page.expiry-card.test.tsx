// Regression test for NSP-005 (review 3jwcb2od P3): an epoch-zero
// deadline must render as "expired", not "no expiry". The buggy code
// used `expiresAt ? ... : ...`, which treated 0 as falsy and skipped
// the expired-at branch entirely.

import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import i18next from 'i18next';
import { I18nextProvider, initReactI18next } from 'react-i18next';
import { beforeAll, describe, expect, it } from 'vitest';
import { en } from '@/app/locales/en';
import { zhCN } from '@/app/locales/zh-CN';
import { ExpiryCard } from '@/features/users/user-detail-page';
import { ThemeProvider } from '@/shared/components/theme-provider';
import { ToasterProvider } from '@/shared/components/ui/toast';
import { formatTimestamp } from '@/shared/lib/utils';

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

function renderCard(expiresAt: number | null) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return render(
    <I18nextProvider i18n={i18next}>
      <QueryClientProvider client={queryClient}>
        <ThemeProvider>
          <ToasterProvider>
            <ExpiryCard userId="u-test" expiresAt={expiresAt} readOnly />
          </ToasterProvider>
        </ThemeProvider>
      </QueryClientProvider>
    </I18nextProvider>,
  );
}

describe('ExpiryCard', () => {
  it('renders "no expiry" only when the deadline is null', () => {
    renderCard(null);
    expect(screen.getByText(en.userDetail.expiry.none)).toBeInTheDocument();
  });

  it('renders an expired-at summary when expires_at is epoch zero', () => {
    renderCard(0);
    const expected = en.userDetail.expiry.expiredAt.replace(
      '{{when}}',
      formatTimestamp(0),
    );
    expect(screen.getByText(expected)).toBeInTheDocument();
    // The "no expiry" copy must not leak through the buggy falsy
    // branch.
    expect(screen.queryByText(en.userDetail.expiry.none)).toBeNull();
  });
});
