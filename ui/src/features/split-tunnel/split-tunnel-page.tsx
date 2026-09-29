// Split-tunnel admin page. Backed by `/api/split-tunnel`: GET status,
// PUT settings (full SplitTunnelConfig), POST refresh. The server
// re-validates on PUT (see SplitTunnelConfig::validate in
// crates/core/src/config.rs) so the local checks here only catch the
// obvious mistakes before the round trip.
//
// Implementation note: the GET status response is a snapshot — it
// echoes back the full editable config plus ipset state and degraded
// flags. The form's dirty detector compares against that snapshot so a
// save sends the full object without clobbering fields the operator did
// not edit.

import type { ApiError } from '@/shared/lib/http';
import type { SplitTunnelIpSetStatus, SplitTunnelSettings, SplitTunnelStatus } from '@/shared/types';
import { AlertTriangle, RefreshCw, Route, Save, Undo2 } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useManagedMode } from '@/features/managed/managed-mode';
import {
  useRefreshSplitTunnelMutation,
  useSplitTunnelStatusQuery,
  useUpdateSplitTunnelMutation,
} from '@/features/split-tunnel/api';
import { Badge } from '@/shared/components/ui/badge';
import { Button } from '@/shared/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/shared/components/ui/card';
import { Input } from '@/shared/components/ui/input';
import { Label } from '@/shared/components/ui/label';
import { Select } from '@/shared/components/ui/select';
import { Switch } from '@/shared/components/ui/switch';
import { useToaster } from '@/shared/components/ui/toast';

// Server defaults; kept in sync with `crates/core/src/config.rs`.
const DEFAULT_SOURCE_KIND: SourceKind = 'auto';
const DEFAULT_REFRESH_INTERVAL_SECS = 86_400;
const DEFAULT_MARK_CN = 0x100;
const DEFAULT_MARK_DEFAULT = 0x101;
const STALE_THRESHOLD_SECS = 30 * 24 * 3_600;
const MIN_REFRESH_INTERVAL_SECS = 60;

type SourceKind = 'auto' | 'file';

interface FormState {
  enabled: boolean;
  interfaceCn: string;
  interfaceDefault: string;
  sourceKind: SourceKind;
  sourceFilePath: string;
  refreshIntervalSecs: string;
  markCn: string;
  markDefault: string;
  markOutboundProxies: boolean;
}

function emptyForm(): FormState {
  return {
    enabled: false,
    interfaceCn: '',
    interfaceDefault: '',
    sourceKind: DEFAULT_SOURCE_KIND,
    sourceFilePath: '',
    refreshIntervalSecs: String(DEFAULT_REFRESH_INTERVAL_SECS),
    markCn: String(DEFAULT_MARK_CN),
    markDefault: String(DEFAULT_MARK_DEFAULT),
    markOutboundProxies: true,
  };
}

function statusToForm(status: SplitTunnelStatus | undefined): FormState {
  if (!status)
    return emptyForm();
  const source = sourceToForm(status.source);
  return {
    enabled: status.enabled,
    interfaceCn: status.interface_cn,
    interfaceDefault: status.interface_default,
    sourceKind: source.kind,
    sourceFilePath: source.filePath,
    refreshIntervalSecs: String(status.refresh_interval_secs || DEFAULT_REFRESH_INTERVAL_SECS),
    markCn: String(status.mark_cn || DEFAULT_MARK_CN),
    markDefault: String(status.mark_default || DEFAULT_MARK_DEFAULT),
    markOutboundProxies: status.mark_outbound_proxies,
  };
}

function sourceToForm(source: string): { kind: SourceKind; filePath: string } {
  const trimmed = source.trim();
  if (trimmed === '' || trimmed === 'auto')
    return { kind: 'auto', filePath: '' };
  return { kind: 'file', filePath: trimmed };
}

function buildPayload(form: FormState): SplitTunnelSettings {
  const source = form.sourceKind === 'auto' ? 'auto' : form.sourceFilePath.trim();
  return {
    enabled: form.enabled,
    interface_cn: form.interfaceCn.trim(),
    interface_default: form.interfaceDefault.trim(),
    source,
    refresh_interval_secs: clampRefreshInterval(form.refreshIntervalSecs),
    mark_outbound_proxies: form.markOutboundProxies,
    mark_cn: clampU32(form.markCn, DEFAULT_MARK_CN),
    mark_default: clampU32(form.markDefault, DEFAULT_MARK_DEFAULT),
  };
}

function clampU32(raw: string, fallback: number): number {
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed < 0)
    return fallback;
  return parsed;
}

function clampRefreshInterval(raw: string): number {
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed <= 0)
    return DEFAULT_REFRESH_INTERVAL_SECS;
  return parsed;
}

interface FormErrors {
  interfaceCn: string | null;
  interfaceDefault: string | null;
  refreshIntervalSecs: string | null;
  marks: string | null;
  sourceFilePath: string | null;
}

function validate(form: FormState, t: (key: string) => string): FormErrors {
  const interfaceCn = form.enabled && form.interfaceCn.trim() === ''
    ? t('splitTunnel.errors.enabledWithoutInterfaceCn')
    : null;

  const cn = form.interfaceCn.trim();
  const def = form.interfaceDefault.trim();
  const interfaceDefault = def !== '' && def === cn
    ? t('splitTunnel.errors.interfaceCnEqualsDefault')
    : null;

  const refreshInterval = Number.parseInt(form.refreshIntervalSecs, 10);
  const refreshIntervalSecs
    = !Number.isFinite(refreshInterval) || refreshInterval < MIN_REFRESH_INTERVAL_SECS
      ? t('splitTunnel.errors.refreshIntervalTooShort')
      : null;

  const markCn = Number.parseInt(form.markCn, 10);
  const markDefault = Number.parseInt(form.markDefault, 10);
  let marks: string | null = null;
  if (!Number.isFinite(markCn) || markCn === 0 || !Number.isFinite(markDefault) || markDefault === 0)
    marks = t('splitTunnel.errors.marksZero');
  else if (markCn === markDefault)
    marks = t('splitTunnel.errors.marksEqual');

  const sourceFilePath = form.sourceKind === 'file' && form.sourceFilePath.trim() === ''
    ? t('splitTunnel.errors.sourceFilePathEmpty')
    : null;

  return { interfaceCn, interfaceDefault, refreshIntervalSecs, marks, sourceFilePath };
}

function hasErrors(errs: FormErrors): boolean {
  return Boolean(
    errs.interfaceCn
    || errs.interfaceDefault
    || errs.refreshIntervalSecs
    || errs.marks
    || errs.sourceFilePath,
  );
}

function formatRelativeAge(ageSecs: number, t: (key: string) => string): string {
  if (ageSecs < 0)
    return t('splitTunnel.splitTunnelIpsetNever');
  const days = Math.floor(ageSecs / 86_400);
  if (days >= 1)
    return days === 1 ? '1 day ago' : `${days} days ago`;
  const hours = Math.floor(ageSecs / 3_600);
  if (hours >= 1)
    return hours === 1 ? '1 hour ago' : `${hours} hours ago`;
  const minutes = Math.floor(ageSecs / 60);
  if (minutes >= 1)
    return minutes === 1 ? '1 minute ago' : `${minutes} minutes ago`;
  return `${ageSecs} seconds ago`;
}

function truncateHash(hash: string): string {
  if (hash.length <= 16)
    return hash;
  return `${hash.slice(0, 16)}…`;
}

export function SplitTunnelPage() {
  const managed = useManagedMode();
  const { t } = useTranslation();
  const toaster = useToaster();
  const status = useSplitTunnelStatusQuery();
  const update = useUpdateSplitTunnelMutation();
  const refresh = useRefreshSplitTunnelMutation();

  // Same baseline pattern as the DNS page: track the last server
  // snapshot we synced from so the dirty detector compares against
  // that, and so external refetches don't clobber an unsaved edit
  // unless the operator hasn't touched the form yet.
  const baselineRef = useRef<FormState | undefined>(undefined);
  const [form, setForm] = useState<FormState>(() => statusToForm(status.data));

  useEffect(() => {
    if (!status.data)
      return;
    const next = statusToForm(status.data);
    const prev = baselineRef.current;
    if (prev && JSON.stringify(prev) === JSON.stringify(next))
      return;
    baselineRef.current = next;
    /* eslint-disable react/set-state-in-effect */
    setForm(next);
    /* eslint-enable react/set-state-in-effect */
  }, [status.data]);

  const errors = useMemo(() => validate(form, t), [form, t]);
  const dirty = useMemo(() => {
    if (!baselineRef.current)
      return false;
    return JSON.stringify(form) !== JSON.stringify(baselineRef.current);
  }, [form]);

  const updateForm = <K extends keyof FormState>(key: K, value: FormState[K]) => {
    setForm((prev) => ({ ...prev, [key]: value }));
  };

  const onSave = () => {
    if (!dirty || hasErrors(errors) || update.isPending)
      return;
    update.mutate(buildPayload(form), {
      onSuccess: () => {
        toaster.success(t('splitTunnel.toasts.saved'));
      },
      onError: (err: ApiError) => {
        if (err.status === 503) {
          toaster.error(t('splitTunnel.toasts.reloadFailed'), err.message);
          return;
        }
        toaster.error(t('splitTunnel.toasts.saveFailed'), err.message);
      },
    });
  };

  const onDiscard = () => {
    if (baselineRef.current)
      setForm(baselineRef.current);
  };

  const onRefresh = () => {
    refresh.mutate(undefined, {
      onSuccess: () => {
        toaster.success(t('splitTunnel.splitTunnelRefreshQueued'));
      },
      onError: (err: ApiError) => {
        toaster.error(t('splitTunnel.splitTunnelRefreshFailed'), err.message);
      },
    });
  };

  return (
    <div className="grid gap-4">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{t('splitTunnel.heading')}</h1>
          <p className="text-sm text-muted-foreground">{t('splitTunnel.subtitle')}</p>
        </div>
        <StatusBadges status={status.data} />
      </div>

      <fieldset disabled={managed} className="grid gap-4">
        <Card>
          <CardHeader className="flex flex-row items-start justify-between gap-4 space-y-0">
            <div className="grid gap-1.5">
              <CardTitle className="flex items-center gap-2 text-base">
                <Route className="h-4 w-4" />
                {t('splitTunnel.splitTunnelEnable')}
              </CardTitle>
              <CardDescription>{t('splitTunnel.splitTunnelEnableHelp')}</CardDescription>
            </div>
            <Switch
              checked={form.enabled}
              disabled={managed}
              onCheckedChange={(v) => updateForm('enabled', Boolean(v))}
              aria-label={t('splitTunnel.splitTunnelEnable')}
            />
          </CardHeader>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t('splitTunnel.interfaces.title')}</CardTitle>
            <CardDescription>{t('splitTunnel.interfaces.subtitle')}</CardDescription>
          </CardHeader>
          <CardContent className="grid gap-4 sm:grid-cols-2">
            <div className="grid gap-2">
              <Label htmlFor="split-iface-cn">{t('splitTunnel.splitTunnelInterfaceCn')}</Label>
              <Input
                id="split-iface-cn"
                value={form.interfaceCn}
                placeholder={t('splitTunnel.splitTunnelInterfaceCnPlaceholder')}
                onChange={(e) => updateForm('interfaceCn', e.target.value)}
                aria-invalid={errors.interfaceCn ? true : undefined}
              />
              {errors.interfaceCn
                ? <p className="text-xs text-destructive">{errors.interfaceCn}</p>
                : null}
            </div>
            <div className="grid gap-2">
              <Label htmlFor="split-iface-default">{t('splitTunnel.splitTunnelInterfaceDefault')}</Label>
              <Input
                id="split-iface-default"
                value={form.interfaceDefault}
                onChange={(e) => updateForm('interfaceDefault', e.target.value)}
                aria-invalid={errors.interfaceDefault ? true : undefined}
              />
              {errors.interfaceDefault
                ? <p className="text-xs text-destructive">{errors.interfaceDefault}</p>
                : <p className="text-xs text-muted-foreground">{t('splitTunnel.splitTunnelInterfaceDefaultHelp')}</p>}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t('splitTunnel.source.title')}</CardTitle>
            <CardDescription>{t('splitTunnel.source.subtitle')}</CardDescription>
          </CardHeader>
          <CardContent className="grid gap-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="grid gap-2">
                <Label htmlFor="split-source-kind">{t('splitTunnel.splitTunnelSourceKind')}</Label>
                <Select
                  id="split-source-kind"
                  value={form.sourceKind}
                  onChange={(e) => updateForm('sourceKind', e.target.value as SourceKind)}
                >
                  <option value="auto">{t('splitTunnel.splitTunnelSourceKindAuto')}</option>
                  <option value="file">{t('splitTunnel.splitTunnelSourceKindFile')}</option>
                </Select>
              </div>
              {form.sourceKind === 'file'
                ? (
                    <div className="grid gap-2">
                      <Label htmlFor="split-source-path">
                        {t('splitTunnel.splitTunnelSourceFilePath')}
                      </Label>
                      <Input
                        id="split-source-path"
                        value={form.sourceFilePath}
                        placeholder={t('splitTunnel.splitTunnelSourceFilePathPlaceholder')}
                        onChange={(e) => updateForm('sourceFilePath', e.target.value)}
                        aria-invalid={errors.sourceFilePath ? true : undefined}
                      />
                      {errors.sourceFilePath
                        ? <p className="text-xs text-destructive">{errors.sourceFilePath}</p>
                        : null}
                    </div>
                  )
                : null}
            </div>

            <IpSetStatusPanel
              ipset={status.data?.ipset ?? null}
              onRefresh={onRefresh}
              refreshing={refresh.isPending}
            />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t('splitTunnel.refresh.title')}</CardTitle>
            <CardDescription>{t('splitTunnel.refresh.subtitle')}</CardDescription>
          </CardHeader>
          <CardContent className="grid gap-2">
            <Label htmlFor="split-refresh-interval">
              {t('splitTunnel.splitTunnelRefreshIntervalSecs')}
            </Label>
            <Input
              id="split-refresh-interval"
              type="number"
              min={MIN_REFRESH_INTERVAL_SECS}
              value={form.refreshIntervalSecs}
              onChange={(e) => updateForm('refreshIntervalSecs', e.target.value)}
              aria-invalid={errors.refreshIntervalSecs ? true : undefined}
            />
            {errors.refreshIntervalSecs
              ? <p className="text-xs text-destructive">{errors.refreshIntervalSecs}</p>
              : <p className="text-xs text-muted-foreground">{t('splitTunnel.splitTunnelRefreshIntervalHelp')}</p>}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t('splitTunnel.marks.title')}</CardTitle>
            <CardDescription>{t('splitTunnel.marks.subtitle')}</CardDescription>
          </CardHeader>
          <CardContent className="grid gap-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="grid gap-2">
                <Label htmlFor="split-mark-cn">{t('splitTunnel.splitTunnelMarkCn')}</Label>
                <Input
                  id="split-mark-cn"
                  type="number"
                  min={1}
                  value={form.markCn}
                  onChange={(e) => updateForm('markCn', e.target.value)}
                  aria-invalid={errors.marks ? true : undefined}
                />
              </div>
              <div className="grid gap-2">
                <Label htmlFor="split-mark-default">{t('splitTunnel.splitTunnelMarkDefault')}</Label>
                <Input
                  id="split-mark-default"
                  type="number"
                  min={1}
                  value={form.markDefault}
                  onChange={(e) => updateForm('markDefault', e.target.value)}
                  aria-invalid={errors.marks ? true : undefined}
                />
              </div>
            </div>
            {errors.marks
              ? <p className="text-xs text-destructive">{errors.marks}</p>
              : null}
            <label className="flex items-center gap-2 text-sm">
              <Switch
                checked={form.markOutboundProxies}
                disabled={managed}
                onCheckedChange={(v) => updateForm('markOutboundProxies', Boolean(v))}
                aria-label={t('splitTunnel.splitTunnelMarkOutboundProxies')}
              />
              {t('splitTunnel.splitTunnelMarkOutboundProxies')}
            </label>
          </CardContent>
        </Card>

        <div className="flex items-center justify-end gap-2">
          <Button
            type="button"
            variant="ghost"
            onClick={onDiscard}
            disabled={!dirty || update.isPending}
          >
            <Undo2 className="mr-2 h-4 w-4" />
            {t('splitTunnel.discard')}
          </Button>
          <Button
            type="button"
            onClick={onSave}
            disabled={!dirty || hasErrors(errors) || update.isPending}
          >
            <Save className="mr-2 h-4 w-4" />
            {update.isPending ? t('splitTunnel.saving') : t('splitTunnel.save')}
          </Button>
        </div>
      </fieldset>
    </div>
  );
}

interface StatusBadgesProps {
  status: SplitTunnelStatus | undefined;
}

function StatusBadges({ status }: StatusBadgesProps) {
  const { t } = useTranslation();
  if (!status)
    return null;
  return (
    <div className="flex flex-col items-end gap-2">
      {status.degraded
        ? (
            <Badge
              variant="destructive"
              title={status.degraded_reason ?? t('splitTunnel.splitTunnelDegradedDefaultReason')}
            >
              <AlertTriangle className="mr-1 h-3 w-3" />
              {t('splitTunnel.splitTunnelDegradedBadge')}
            </Badge>
          )
        : null}
      {status.userspace_wg_mangle_skipped
        ? (
            <Badge
              className="border-amber-300 bg-amber-100 text-amber-900 dark:border-amber-500/40 dark:bg-amber-500/10 dark:text-amber-200"
              variant="outline"
              title={t('splitTunnel.splitTunnelUserspaceWgSkippedTooltip')}
            >
              {t('splitTunnel.splitTunnelUserspaceWgSkippedBadge')}
            </Badge>
          )
        : null}
    </div>
  );
}

interface IpSetStatusPanelProps {
  ipset: SplitTunnelIpSetStatus | null;
  onRefresh: () => void;
  refreshing: boolean;
}

function IpSetStatusPanel({ ipset, onRefresh, refreshing }: IpSetStatusPanelProps) {
  const { t } = useTranslation();
  const age = ipset?.age_secs ?? null;
  const stale = age != null && age > STALE_THRESHOLD_SECS;
  const lastRefresh = ipset?.last_refresh_at ?? null;
  const ageLabel = lastRefresh == null || age == null
    ? t('splitTunnel.splitTunnelIpsetNever')
    : formatRelativeAge(age, t);

  return (
    <div className="grid gap-3 rounded-md border border-border bg-background/40 p-3">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-sm font-medium">
          {t('splitTunnel.splitTunnelIpsetStateTitle')}
        </h3>
        <div className="flex items-center gap-2">
          {stale
            ? (
                <Badge className="border-amber-300 bg-amber-100 text-amber-900 dark:border-amber-500/40 dark:bg-amber-500/10 dark:text-amber-200">
                  {t('splitTunnel.splitTunnelIpsetStale')}
                </Badge>
              )
            : null}
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={onRefresh}
            disabled={refreshing}
          >
            <RefreshCw className={`mr-2 h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            {refreshing ? t('splitTunnel.splitTunnelRefreshing') : t('splitTunnel.splitTunnelRefreshNow')}
          </Button>
        </div>
      </div>
      <dl className="grid gap-2 text-sm sm:grid-cols-3">
        <div className="grid gap-0.5">
          <dt className="text-xs text-muted-foreground">{t('splitTunnel.splitTunnelIpsetEntries')}</dt>
          <dd className="font-mono">{ipset?.entries ?? 0}</dd>
        </div>
        <div className="grid gap-0.5">
          <dt className="text-xs text-muted-foreground">{t('splitTunnel.splitTunnelIpsetHash')}</dt>
          <dd className="font-mono break-all">
            {ipset?.content_hash ? truncateHash(ipset.content_hash) : '—'}
          </dd>
        </div>
        <div className="grid gap-0.5">
          <dt className="text-xs text-muted-foreground">{t('splitTunnel.splitTunnelIpsetAge')}</dt>
          <dd className="font-mono">{ageLabel}</dd>
        </div>
      </dl>
    </div>
  );
}

export default SplitTunnelPage;
