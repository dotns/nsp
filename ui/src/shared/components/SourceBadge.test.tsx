import { render, screen } from '@testing-library/react';
import i18next from 'i18next';
import { I18nextProvider, initReactI18next } from 'react-i18next';
import { beforeAll, describe, expect, it } from 'vitest';
import { en } from '@/app/locales/en';
import { zhCN } from '@/app/locales/zh-CN';
import { SourceBadge } from '@/shared/components/SourceBadge';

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

function renderBadge(source: 'user' | 'wg-driver' | 'split-driver') {
  return render(
    <I18nextProvider i18n={i18next}>
      <SourceBadge source={source} />
    </I18nextProvider>,
  );
}

describe('sourceBadge', () => {
  it('renders split-driver distinctly', () => {
    renderBadge('split-driver');

    const badge = screen.getByText(en.iptables.sources.splitDriver);
    expect(badge).toBeInTheDocument();
    expect(badge).not.toHaveClass('bg-emerald-100');
  });
});
