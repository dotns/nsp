// DNS forwarder page. Backed by `/api/dns` GET+PUT. PUT validates
// server-side via `dns_driver::validate` *before* the DB write, then
// hot-reloads the live driver via `DnsDriver::apply` (atomic upstream
// swap, per-port rebind on bind tuple change). We mirror the same
// validation locally to catch obvious mistakes (wildcard binds,
// enabled-without-upstreams) before the round trip.

import type { ApiError } from '@/shared/lib/http';
import type { DnsConfig, DnsUpstream } from '@/shared/types';
import { AlertTriangle, Globe2, Loader2, Plus, RefreshCw, Save, Trash2 } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useDnsQuery, useUpdateDnsMutation } from '@/features/dns/api';
import { useManagedMode } from '@/features/managed/managed-mode';
import { EmptyState } from '@/shared/components/empty-state';
import { Button } from '@/shared/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/shared/components/ui/card';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/shared/components/ui/dialog';
import { Input } from '@/shared/components/ui/input';
import { Label } from '@/shared/components/ui/label';
import { Separator } from '@/shared/components/ui/separator';
import { Switch } from '@/shared/components/ui/switch';
import { useToaster } from '@/shared/components/ui/toast';

// Wildcard binds are rejected server-side; mirror the check locally so
// the operator sees a hint before the round trip.
const WILDCARD_BINDS = new Set(['0.0.0.0', '::', '0:0:0:0:0:0:0:0']);

function isWildcardBind(value: string): boolean {
  return WILDCARD_BINDS.has(value.trim());
}

function emptyUpstream(): DnsUpstream {
  return { url: '', tls_insecure: false, tls_server_name: '' };
}

function normaliseString(v: string | null | undefined): string {
  return (v ?? '').trim();
}

function normaliseUpstream(u: DnsUpstream): DnsUpstream {
  // Drop empty `tls_server_name` to null and only attach the field
  // when the URL is `tls://`. The server tolerates the extra fields,
  // but a null keeps the persisted shape minimal and stable across
  // round trips so dirty-detection doesn't false-positive.
  const url = u.url.trim();
  const isTls = url.toLowerCase().startsWith('tls://');
  const sni = normaliseString(u.tls_server_name);
  // The TLS file paths have no editor here; keep them as loaded so a save
  // does not drop them, and only on TLS upstreams, which the server needs.
  const files = isTls
    ? Object.fromEntries(
        (['tls_ca', 'tls_client_cert', 'tls_client_key'] as const)
          .filter((key) => normaliseString(u[key]) !== '')
          .map((key) => [key, normaliseString(u[key])]),
      )
    : {};
  return {
    url,
    tls_insecure: Boolean(u.tls_insecure),
    tls_server_name: isTls && sni ? sni : null,
    ...files,
  };
}

function buildPayload(form: FormState): DnsConfig {
  return {
    enabled: form.enabled,
    port: form.port.trim() === '' ? null : Number.parseInt(form.port, 10),
    primary_bind: form.primaryBind.trim() === '' ? null : form.primaryBind.trim(),
    secondary_bind: form.secondaryBind.trim() === '' ? null : form.secondaryBind.trim(),
    query_timeout_ms:
      form.queryTimeoutMs.trim() === '' ? null : Number.parseInt(form.queryTimeoutMs, 10),
    primary_upstreams: form.primaryUpstreams
      .filter((u) => u.url.trim() !== '')
      .map(normaliseUpstream),
    secondary_upstreams: form.secondaryUpstreams
      .filter((u) => u.url.trim() !== '')
      .map(normaliseUpstream),
    hosts: form.hosts,
  };
}

function configToForm(cfg: DnsConfig | undefined): FormState {
  return {
    enabled: cfg?.enabled ?? false,
    port: cfg?.port == null ? '' : String(cfg.port),
    primaryBind: cfg?.primary_bind ?? '',
    secondaryBind: cfg?.secondary_bind ?? '',
    queryTimeoutMs: cfg?.query_timeout_ms == null ? '' : String(cfg.query_timeout_ms),
    primaryUpstreams: (cfg?.primary_upstreams ?? []).map((u) => ({
      ...u,
      tls_insecure: u.tls_insecure ?? false,
      tls_server_name: u.tls_server_name ?? '',
    })),
    secondaryUpstreams: (cfg?.secondary_upstreams ?? []).map((u) => ({
      ...u,
      tls_insecure: u.tls_insecure ?? false,
      tls_server_name: u.tls_server_name ?? '',
    })),
    hosts: cfg?.hosts ?? {},
  };
}

interface FormState {
  enabled: boolean;
  port: string;
  primaryBind: string;
  secondaryBind: string;
  queryTimeoutMs: string;
  primaryUpstreams: DnsUpstream[];
  secondaryUpstreams: DnsUpstream[];
  hosts: Record<string, string>;
}

export function DnsPage() {
  const managed = useManagedMode();
  const { t } = useTranslation();
  const toaster = useToaster();
  const dns = useDnsQuery();
  const update = useUpdateDnsMutation();

  // Track the latest server snapshot so we can diff dirty state
  // without re-rendering on every form mutation, and so external
  // refetches (e.g. `qc.invalidateQueries`) replace stale local state
  // without clobbering an unsaved edit unless the operator hasn't
  // touched the form yet.
  const lastServerCfgRef = useRef<DnsConfig | undefined>(undefined);
  const [form, setForm] = useState<FormState>(() => configToForm(dns.data));
  const [confirmOpen, setConfirmOpen] = useState(false);

  useEffect(() => {
    if (!dns.data)
      return;
    // Only overwrite local form state when the server snapshot
    // actually changed. JSON serialisation is good-enough here — the
    // structure is small and entries are normalised.
    const cur = JSON.stringify(dns.data);
    const prev = lastServerCfgRef.current ? JSON.stringify(lastServerCfgRef.current) : null;
    if (prev === cur)
      return;
    lastServerCfgRef.current = dns.data;
    /* eslint-disable react/set-state-in-effect */
    setForm(configToForm(dns.data));
    /* eslint-enable react/set-state-in-effect */
  }, [dns.data]);

  const filledPrimary = form.primaryUpstreams.filter((u) => u.url.trim() !== '');
  const filledSecondary = form.secondaryUpstreams.filter((u) => u.url.trim() !== '');

  const enabledWithoutUpstreams
    = form.enabled && filledPrimary.length === 0 && filledSecondary.length === 0;

  // Wildcard checks only matter when the listener will actually bind:
  // DNS must be enabled, and the matching upstream group must have at
  // least one filled URL. A wildcard leftover in a disabled or inactive
  // group is harmless — the server skips bind validation in those cases
  // and the local check must agree, otherwise a server-valid config
  // becomes unsaveable.
  const primaryBindWildcard
    = form.enabled
      && form.primaryBind.trim() !== ''
      && isWildcardBind(form.primaryBind)
      && filledPrimary.length > 0;
  const secondaryBindWildcard
    = form.enabled
      && form.secondaryBind.trim() !== ''
      && isWildcardBind(form.secondaryBind)
      && filledSecondary.length > 0;

  const dirty = useMemo(() => {
    if (!lastServerCfgRef.current)
      return false;
    return JSON.stringify(buildPayload(form)) !== JSON.stringify(buildPayload(configToForm(lastServerCfgRef.current)));
  }, [form]);

  const blocked
    = enabledWithoutUpstreams || primaryBindWildcard || secondaryBindWildcard;

  const updateForm = <K extends keyof FormState>(key: K, value: FormState[K]) => {
    setForm((prev) => ({ ...prev, [key]: value }));
  };

  const updateUpstream = (
    group: 'primaryUpstreams' | 'secondaryUpstreams',
    index: number,
    patch: Partial<DnsUpstream>,
  ) => {
    setForm((prev) => ({
      ...prev,
      [group]: prev[group].map((u, i) => (i === index ? { ...u, ...patch } : u)),
    }));
  };

  const addUpstream = (group: 'primaryUpstreams' | 'secondaryUpstreams') => {
    setForm((prev) => ({ ...prev, [group]: [...prev[group], emptyUpstream()] }));
  };

  const removeUpstream = (
    group: 'primaryUpstreams' | 'secondaryUpstreams',
    index: number,
  ) => {
    setForm((prev) => ({
      ...prev,
      [group]: prev[group].filter((_, i) => i !== index),
    }));
  };

  const onSaveClick = () => {
    if (blocked || !dirty)
      return;
    setConfirmOpen(true);
  };

  const onConfirm = () => {
    update.mutate(buildPayload(form), {
      onSuccess: (data) => {
        lastServerCfgRef.current = data;
        setForm(configToForm(data));
        setConfirmOpen(false);
        toaster.success(t('dns.toasts.saved'));
      },
      onError: (err: ApiError) => {
        setConfirmOpen(false);
        toaster.error(t('dns.toasts.saveFailed'), err.message);
      },
    });
  };

  const heading = (
    <div className="flex items-start justify-between gap-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{t('dns.heading')}</h1>
        <p className="text-sm text-muted-foreground">{t('dns.subtitle')}</p>
      </div>
    </div>
  );

  // Initial loading and error states: no server snapshot is available
  // yet, so the editable form is suppressed. Once a snapshot lands a
  // later refetch failure keeps the form mounted and downgrades to the
  // inline stale-data warning below.
  if (!dns.data) {
    if (dns.error) {
      return (
        <div className="grid gap-4">
          {heading}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <AlertTriangle className="h-4 w-4 text-destructive" />
                {t('dns.errorTitle')}
              </CardTitle>
              <CardDescription>
                {t('dns.errorBody', { message: dns.error.message })}
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Button
                variant="outline"
                size="sm"
                onClick={() => dns.refetch()}
                disabled={dns.isFetching}
              >
                <RefreshCw
                  className={`mr-2 h-4 w-4 ${dns.isFetching ? 'animate-spin' : ''}`}
                />
                {t('common.retry')}
              </Button>
            </CardContent>
          </Card>
        </div>
      );
    }
    return (
      <div className="grid gap-4">
        {heading}
        <Card>
          <CardContent className="p-0">
            <EmptyState
              icon={<Loader2 className="h-8 w-8 animate-spin" />}
              title={t('dns.loadingTitle')}
            />
          </CardContent>
        </Card>
      </div>
    );
  }

  const staleRefreshError = dns.error;

  return (
    <div className="grid gap-4">
      {heading}

      <fieldset disabled={managed} className="grid gap-4">
        {staleRefreshError
          ? (
              <div
                role="status"
                className="flex items-start gap-2 rounded-md border border-amber-300 bg-amber-50 p-3 text-xs text-amber-900 dark:border-amber-500/40 dark:bg-amber-500/10 dark:text-amber-200"
              >
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{t('dns.staleWarning', { message: staleRefreshError.message })}</span>
              </div>
            )
          : null}

        {enabledWithoutUpstreams
          ? (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-md border border-amber-300 bg-amber-50 p-3 text-xs text-amber-900 dark:border-amber-500/40 dark:bg-amber-500/10 dark:text-amber-200"
              >
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{t('dns.errorEnabledNoUpstreams')}</span>
              </div>
            )
          : null}

        <Card>
          <CardHeader className="flex flex-row items-start justify-between gap-4 space-y-0">
            <div className="grid gap-1.5">
              <CardTitle className="flex items-center gap-2 text-base">
                <Globe2 className="h-4 w-4" />
                {t('dns.runtime.title')}
              </CardTitle>
              <CardDescription>{t('dns.runtime.subtitle')}</CardDescription>
            </div>
            <Switch
              checked={form.enabled}
              disabled={managed}
              onCheckedChange={(v) => updateForm('enabled', Boolean(v))}
              aria-label={t('dns.enabled')}
            />
          </CardHeader>
          <CardContent className="grid gap-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="grid gap-2">
                <Label htmlFor="dns-port">{t('dns.port')}</Label>
                <Input
                  id="dns-port"
                  type="number"
                  min={1}
                  max={65535}
                  placeholder="53"
                  value={form.port}
                  onChange={(e) => updateForm('port', e.target.value)}
                />
                <p className="text-xs text-muted-foreground">{t('dns.portHelp')}</p>
              </div>
              <div className="grid gap-2">
                <Label htmlFor="dns-timeout">{t('dns.queryTimeoutMs')}</Label>
                <Input
                  id="dns-timeout"
                  type="number"
                  min={50}
                  max={60000}
                  placeholder="2500"
                  value={form.queryTimeoutMs}
                  onChange={(e) => updateForm('queryTimeoutMs', e.target.value)}
                />
                <p className="text-xs text-muted-foreground">{t('dns.queryTimeoutMsHelp')}</p>
              </div>
            </div>

            <Separator />

            <div className="grid gap-4 sm:grid-cols-2">
              <BindField
                id="dns-primary-bind"
                label={t('dns.primaryBind')}
                value={form.primaryBind}
                onChange={(v) => updateForm('primaryBind', v)}
                help={t('dns.bindHelp')}
                wildcardError={primaryBindWildcard ? t('dns.errorWildcardBind') : null}
              />
              <BindField
                id="dns-secondary-bind"
                label={t('dns.secondaryBind')}
                value={form.secondaryBind}
                onChange={(v) => updateForm('secondaryBind', v)}
                help={t('dns.bindHelp')}
                wildcardError={secondaryBindWildcard ? t('dns.errorWildcardBind') : null}
              />
            </div>
          </CardContent>
        </Card>

        <UpstreamTableCard
          title={t('dns.primaryUpstreams')}
          description={t('dns.primaryUpstreamsHelp')}
          rows={form.primaryUpstreams}
          onChange={(i, patch) => updateUpstream('primaryUpstreams', i, patch)}
          onAdd={() => addUpstream('primaryUpstreams')}
          onRemove={(i) => removeUpstream('primaryUpstreams', i)}
          idPrefix="dns-up-primary"
        />

        <UpstreamTableCard
          title={t('dns.secondaryUpstreams')}
          description={t('dns.secondaryUpstreamsHelp')}
          rows={form.secondaryUpstreams}
          onChange={(i, patch) => updateUpstream('secondaryUpstreams', i, patch)}
          onAdd={() => addUpstream('secondaryUpstreams')}
          onRemove={(i) => removeUpstream('secondaryUpstreams', i)}
          idPrefix="dns-up-secondary"
        />

        <div className="flex items-center justify-end gap-2">
          <Button
            type="button"
            onClick={onSaveClick}
            disabled={!dirty || blocked || update.isPending}
          >
            <Save className="mr-2 h-4 w-4" />
            {update.isPending ? t('dns.savingProgress') : t('dns.save')}
          </Button>
        </div>

        {confirmOpen
          ? (
              <ConfirmDialog
                submitting={update.isPending}
                onCancel={() => setConfirmOpen(false)}
                onConfirm={onConfirm}
              />
            )
          : null}
      </fieldset>
    </div>
  );
}

interface BindFieldProps {
  id: string;
  label: string;
  value: string;
  onChange: (v: string) => void;
  help: string;
  wildcardError: string | null;
}

function BindField({ id, label, value, onChange, help, wildcardError }: BindFieldProps) {
  return (
    <div className="grid gap-2">
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder="10.255.0.1"
        aria-invalid={wildcardError ? true : undefined}
      />
      {wildcardError
        ? <p className="text-xs text-destructive">{wildcardError}</p>
        : <p className="text-xs text-muted-foreground">{help}</p>}
    </div>
  );
}

interface UpstreamTableCardProps {
  title: string;
  description: string;
  rows: DnsUpstream[];
  onChange: (index: number, patch: Partial<DnsUpstream>) => void;
  onAdd: () => void;
  onRemove: (index: number) => void;
  idPrefix: string;
}

function UpstreamTableCard({
  title,
  description,
  rows,
  onChange,
  onAdd,
  onRemove,
  idPrefix,
}: UpstreamTableCardProps) {
  const managed = useManagedMode();
  const { t } = useTranslation();
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{title}</CardTitle>
        <CardDescription>{description}</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        {rows.length === 0
          ? (
              <p className="text-xs text-muted-foreground">{t('dns.upstreamsEmpty')}</p>
            )
          : (
              <div className="grid gap-3">
                {rows.map((row, i) => {
                  const tls = row.url.trim().toLowerCase().startsWith('tls://');
                  return (
                    <div
                      // eslint-disable-next-line react/no-array-index-key
                      key={`${idPrefix}-${i}`}
                      className="grid gap-2 rounded-md border border-border bg-background/40 p-3"
                    >
                      <div className="flex items-start gap-2">
                        <div className="grid flex-1 gap-1.5">
                          <Label htmlFor={`${idPrefix}-url-${i}`} className="text-xs">
                            {t('dns.upstreamUrl')}
                          </Label>
                          <Input
                            id={`${idPrefix}-url-${i}`}
                            value={row.url}
                            placeholder="udp://1.1.1.1:53"
                            onChange={(e) => onChange(i, { url: e.target.value })}
                          />
                        </div>
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon"
                          className="mt-6"
                          onClick={() => onRemove(i)}
                          aria-label={t('dns.removeUpstream')}
                        >
                          <Trash2 className="h-4 w-4" />
                        </Button>
                      </div>
                      <div className="grid items-end gap-2 sm:grid-cols-[1fr_auto]">
                        <div className="grid gap-1.5">
                          <Label
                            htmlFor={`${idPrefix}-sni-${i}`}
                            className={`text-xs ${tls ? '' : 'text-muted-foreground/60'}`}
                          >
                            {t('dns.tlsServerName')}
                          </Label>
                          <Input
                            id={`${idPrefix}-sni-${i}`}
                            value={row.tls_server_name ?? ''}
                            placeholder={tls ? 'one.one.one.one' : t('dns.tlsServerNameDisabled')}
                            disabled={managed || !tls}
                            onChange={(e) => onChange(i, { tls_server_name: e.target.value })}
                          />
                        </div>
                        <label
                          htmlFor={`${idPrefix}-insecure-${i}`}
                          className={`flex items-center gap-2 text-xs ${tls ? '' : 'text-muted-foreground/60'}`}
                        >
                          <Switch
                            id={`${idPrefix}-insecure-${i}`}
                            checked={Boolean(row.tls_insecure)}
                            disabled={managed || !tls}
                            onCheckedChange={(v) => onChange(i, { tls_insecure: Boolean(v) })}
                            aria-label={t('dns.tlsInsecure')}
                          />
                          {t('dns.tlsInsecure')}
                        </label>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
        <div>
          <Button type="button" variant="outline" size="sm" onClick={onAdd}>
            <Plus className="mr-2 h-4 w-4" />
            {t('dns.addUpstream')}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

interface ConfirmDialogProps {
  submitting: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}

function ConfirmDialog({ submitting, onCancel, onConfirm }: ConfirmDialogProps) {
  const managed = useManagedMode();
  const { t } = useTranslation();
  return (
    <Dialog open onOpenChange={(v) => !v && !submitting && onCancel()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-amber-600 dark:text-amber-400" />
            {t('dns.confirmTitle')}
          </DialogTitle>
          <DialogDescription>{t('dns.confirmBody')}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button type="button" variant="ghost" disabled={submitting} onClick={onCancel}>
            {t('common.cancel')}
          </Button>
          <Button
            type="button"
            variant="destructive"
            disabled={managed || submitting}
            onClick={onConfirm}
          >
            {submitting ? t('dns.savingProgress') : t('dns.confirmAction')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export default DnsPage;
