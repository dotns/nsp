// Read-only admin widget for the QUIC obfuscation gateway. Mounts on
// the WireGuard service detail page and polls `GET /api/wg/quic/status`
// at 30s — the cadence reflects how slowly the underlying state
// changes (cert rotation, mode downgrade, slot reaper).

import type { WgQuicStatus } from '@/shared/types';
import { Globe } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useWgQuicStatusQuery } from '@/features/services/api';
import { Badge } from '@/shared/components/ui/badge';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/shared/components/ui/card';

interface QuicStatusCardProps {
  /**
   * Optional injected snapshot — when provided, the card renders this
   * shape directly without polling. Lets the services detail page reuse
   * an already-fetched status without firing a second query, and lets
   * tests render against a known payload.
   */
  status?: WgQuicStatus | null;
}

export function QuicStatusCard({ status }: QuicStatusCardProps = {}) {
  const { t } = useTranslation();
  const query = useWgQuicStatusQuery({ enabled: status === undefined });
  const data = status ?? query.data ?? null;
  const driverDown = status === undefined && (query.error?.isUnavailable() ?? false);

  return (
    <Card data-testid="quic-status-card">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <Globe className="h-4 w-4" />
          {t('services.quicStatus.title')}
          {data
            ? (
                data.enabled
                  ? <Badge variant="success">{t('services.quicStatus.enabled')}</Badge>
                  : <Badge variant="muted">{t('services.quicStatus.disabled')}</Badge>
              )
            : null}
        </CardTitle>
        <CardDescription>{t('services.quicStatus.subtitle')}</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-2 text-sm">
        {driverDown
          ? (
              <p className="text-xs text-muted-foreground" role="status">
                {t('services.quicStatus.unavailable')}
              </p>
            )
          : null}
        {!driverDown && !data
          ? (
              <p className="text-xs text-muted-foreground">
                {t('services.quicStatus.loading')}
              </p>
            )
          : null}
        {data
          ? (
              <dl className="grid gap-1">
                <Field label={t('services.quicStatus.listen')} value={data.listen} />
                <Field label={t('services.quicStatus.mode')} value={data.mode} />
                <Field
                  label={t('services.quicStatus.activeSlots')}
                  value={String(data.active_slots ?? 0)}
                  testId="quic-status-active-slots"
                />
                <Field label={t('services.quicStatus.certSource')} value={data.cert_source} />
              </dl>
            )
          : null}
      </CardContent>
    </Card>
  );
}

interface FieldProps {
  label: string;
  value: string;
  testId?: string;
}

function Field({ label, value, testId }: FieldProps) {
  return (
    <div className="grid grid-cols-[160px_1fr] items-baseline gap-2">
      <dt className="text-xs uppercase tracking-wide text-muted-foreground">{label}</dt>
      <dd
        className="break-all font-mono text-xs text-foreground/90"
        data-testid={testId}
      >
        {value}
      </dd>
    </div>
  );
}

export default QuicStatusCard;
