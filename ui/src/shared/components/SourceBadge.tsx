import type { IptablesSource } from '@/shared/types';
import { useTranslation } from 'react-i18next';
import { Badge } from '@/shared/components/ui/badge';

export function SourceBadge({ source }: { source: IptablesSource }) {
  const { t } = useTranslation();
  if (source === 'wg-driver') {
    return <Badge variant="secondary">{t('iptables.sources.wgDriver')}</Badge>;
  }
  if (source === 'split-driver') {
    return <Badge variant="outline">{t('iptables.sources.splitDriver')}</Badge>;
  }
  return <Badge variant="success">{t('iptables.sources.user')}</Badge>;
}
