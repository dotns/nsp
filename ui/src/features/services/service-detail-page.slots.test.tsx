// SS-001 P7: ServiceDetailPage Shadowsocks "Listener slots" card.
//
// Renders the standalone `SsSlotsCard` because it's the unit of work;
// the surrounding ShadowsocksDetail composes status + users + slots and
// dragging the full route here would force us to mock the services API
// without exercising the slot-sort behaviour.

import type { SsSlot } from '@/shared/types';
import { render, screen, within } from '@testing-library/react';
import i18next from 'i18next';
import { I18nextProvider, initReactI18next } from 'react-i18next';
import { beforeAll, describe, expect, it } from 'vitest';
import { en } from '@/app/locales/en';
import { zhCN } from '@/app/locales/zh-CN';
import { sortSlots, SsSlotsCard } from '@/features/services/service-detail-page';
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

function renderCard(slots: SsSlot[], defaultPort: number | null) {
  return render(
    <I18nextProvider i18n={i18next}>
      <ThemeProvider>
        <SsSlotsCard slots={slots} defaultPort={defaultPort} />
      </ThemeProvider>
    </I18nextProvider>,
  );
}

describe('ssSlotsCard', () => {
  it('renders slots sorted by port ascending', () => {
    renderCard(
      [
        { port: 4502, users: ['carol'] },
        { port: 4433, users: ['alice', 'bob'] },
        { port: 4500, users: ['dan'] },
      ],
      4433,
    );

    expect(screen.getByText(
      en.serviceDetail.ss.slotHeading.replace('{{count}}', '3'),
    )).toBeInTheDocument();

    const rows = screen.getAllByRole('row');
    // First row is the header; assert data rows by index.
    const dataPortCells = rows.slice(1).map((row) => {
      const cells = within(row).getAllByRole('cell');
      return cells[0]?.textContent ?? '';
    });
    // Default port (4433) carries multiple users, so it floats first
    // per the brief. The remaining slots stay in ascending order.
    expect(dataPortCells[0]).toContain('4433');
    expect(dataPortCells[1]).toContain('4500');
    expect(dataPortCells[2]).toContain('4502');
  });

  it('falls back to plain ascending order when the default slot has at most one user', () => {
    const sorted = sortSlots(
      [
        { port: 4502, users: ['carol'] },
        { port: 4500, users: ['dan'] },
        { port: 4433, users: ['alice'] },
      ],
      4433,
    );
    expect(sorted.map((s) => s.port)).toEqual([4433, 4500, 4502]);
  });

  it('renders the empty-state when no slots are provided', () => {
    renderCard([], 4433);
    expect(screen.getByText(en.serviceDetail.ss.slotEmpty)).toBeInTheDocument();
  });
});
