import type { ReactNode } from 'react';
import type { SecretBlock } from '@/features/users/components/secret-reveal';
import type { SsSlot, UserProxyEnabled, UserSsEnabled, UserWgEnabled } from '@/shared/types';
import { Link, useNavigate, useParams } from '@tanstack/react-router';
import { ArrowLeft, Check, KeyRound, RefreshCw, Trash2 } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useProxyStatusQuery, useSsStatusQuery, useWgStatusQuery } from '@/features/services/api';
import {
  useDeleteUserMutation,
  useDisableUserProxyMutation,
  useDisableUserSsMutation,
  useDisableUserWgMutation,
  useEnableUserProxyMutation,
  useEnableUserSsMutation,
  useEnableUserWgMutation,
  useRotateUserProxyMutation,
  useRotateUserSsMutation,
  useRotateUserWgMutation,
  useSsPortPreflightMutation,
  useUpdateUserMutation,
  useUpdateUserSsPortMutation,
  useUpdateUserSsRateMutation,
  useUpdateUserWgRateMutation,
  useUserProxyDetailQuery,
  useUsersQuery,
  useUserSsDetailQuery,
  useUserSsRateQuery,
  useUserWgDetailQuery,
  useUserWgRateQuery,
} from '@/features/users/api';
import { SecretReveal } from '@/features/users/components/secret-reveal';
import { Badge } from '@/shared/components/ui/badge';
import { Button, buttonVariants } from '@/shared/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/shared/components/ui/card';
import { Input } from '@/shared/components/ui/input';
import { Label } from '@/shared/components/ui/label';
import { Switch } from '@/shared/components/ui/switch';
import { useToaster } from '@/shared/components/ui/toast';
import { formatBytes, formatRelativeSeconds, formatTimestamp } from '@/shared/lib/utils';

export function UserDetailPage() {
  const { name } = useParams({ from: '/_auth/users/$name' });
  const navigate = useNavigate();
  const toaster = useToaster();
  const { t } = useTranslation();
  const decoded = decodeURIComponent(name);

  const users = useUsersQuery();
  const ssStatus = useSsStatusQuery();
  const wgStatus = useWgStatusQuery();
  const proxyStatus = useProxyStatusQuery();
  const user = useMemo(() => users.data?.find((u) => u.name === decoded), [users.data, decoded]);

  const ssDetail = useUserSsDetailQuery(user?.id ?? '', { enabled: !!user?.ss_enabled });
  const wgDetail = useUserWgDetailQuery(user?.id ?? '', { enabled: !!user?.wg_enabled });
  const proxyDetail = useUserProxyDetailQuery(user?.id ?? '', {
    enabled: !!user?.proxy_enabled,
  });

  const enableSs = useEnableUserSsMutation();
  const disableSs = useDisableUserSsMutation();
  const rotateSs = useRotateUserSsMutation();
  const enableWg = useEnableUserWgMutation();
  const disableWg = useDisableUserWgMutation();
  const rotateWg = useRotateUserWgMutation();
  const enableProxy = useEnableUserProxyMutation();
  const disableProxy = useDisableUserProxyMutation();
  const rotateProxy = useRotateUserProxyMutation();
  const deleteUser = useDeleteUserMutation();
  // Two flavours of "unavailable":
  //   - absent  → driver isn't loaded at all (boot config disabled it).
  //               POST /api/users/:id/{ss,wg} returns 503; we hard-disable
  //               toggles + actions because nothing useful happens.
  //   - paused  → driver is loaded but its preconditions haven't been met
  //               (e.g. WG without CAP_NET_ADMIN). The server still accepts
  //               enable / rotate, persists the row, and reconciles into
  //               the live device once it comes up. UI keeps controls live
  //               and shows a hint instead.
  const ssAbsent = ssStatus.error?.isUnavailable() ?? false;
  const ssPaused = !ssAbsent && ssStatus.data?.available === false;
  const wgAbsent = wgStatus.error?.isUnavailable() ?? false;
  const wgPaused = !wgAbsent && wgStatus.data?.available === false;
  const proxyAbsent = proxyStatus.error?.isUnavailable() ?? false;
  // The proxy status endpoint never 503s (it returns
  // `available:false` instead, mirroring SS/WG), so use the data flag
  // as the "absent" signal. Reasoning split into discrete predicates
  // to keep the boolean precedence unambiguous.
  const proxyData = proxyStatus.data;
  const proxyDriverGone = proxyAbsent
    || (proxyData?.available === false
      && proxyData?.running === false
      && (proxyData?.reason?.includes('disabled in configuration') ?? false));
  const proxyPaused = !proxyDriverGone && proxyData?.available === false;
  const ssUnavailable = ssAbsent;
  const wgUnavailable = wgAbsent;
  const proxyUnavailable = !!proxyDriverGone;

  const [reveal, setReveal] = useState<{ title: string; blocks: SecretBlock[] } | null>(null);

  const showSs = (m: UserSsEnabled, kind: 'created' | 'rotated') => {
    const titleKey
      = kind === 'created'
        ? 'userDetail.shadowsocks.revealCreated'
        : 'userDetail.shadowsocks.revealRotated';
    setReveal({
      title: t(titleKey, { name: m.name }),
      blocks: [
        {
          label: t('userDetail.reveal.sip002'),
          value: m.url,
          filename: `${slug(m.name)}.ss.txt`,
          qrPath: `/api/users/${encodeURIComponent(m.user_id)}/ss/qr`,
        },
        {
          label: t('userDetail.reveal.psk'),
          value: m.psk,
          filename: `${slug(m.name)}.psk.txt`,
          advanced: true,
        },
        {
          label: t('userDetail.reveal.serverPsk'),
          value: m.server_psk,
          filename: `${slug(m.name)}.server-psk.txt`,
          advanced: true,
        },
      ],
    });
  };

  const showProxy = (m: UserProxyEnabled, kind: 'created' | 'rotated') => {
    const titleKey
      = kind === 'created'
        ? 'userDetail.proxy.revealCreated'
        : 'userDetail.proxy.revealRotated';
    setReveal({
      title: t(titleKey, { name: m.name }),
      blocks: [
        {
          label: t('userDetail.reveal.socks5Url'),
          value: m.socks5_url,
          filename: `${slug(m.name)}.socks5.txt`,
        },
        {
          label: t('userDetail.reveal.httpUrl'),
          value: m.http_url,
          filename: `${slug(m.name)}.http.txt`,
        },
        {
          label: t('userDetail.reveal.proxyUsername'),
          value: m.username,
          filename: `${slug(m.name)}.proxy-user.txt`,
          advanced: true,
        },
        {
          label: t('userDetail.reveal.proxyPassword'),
          value: m.password,
          filename: `${slug(m.name)}.proxy-pass.txt`,
          advanced: true,
        },
      ],
    });
  };

  const showWg = (m: UserWgEnabled, kind: 'created' | 'rotated') => {
    // conf + QR are assembled client-side so the private half, when present,
    // never leaves the browser. If the caller supplied their own public key
    // there is no `private_key`; we still render the conf + QR for the
    // public parts.
    const conf = buildClientWgConf(m);
    const titleKey
      = kind === 'created'
        ? 'userDetail.wireguard.revealCreated'
        : 'userDetail.wireguard.revealRotated';
    const blocks: SecretBlock[] = [
      {
        label: t('userDetail.reveal.wgConf'),
        value: conf,
        filename: `${slug(m.peer.name ?? m.peer.id)}.conf`,
        qrData: conf,
      },
    ];
    if (m.secrets?.private_key) {
      blocks.push({
        label: t('userDetail.reveal.privateKey'),
        value: m.secrets.private_key,
        filename: `${slug(m.peer.name ?? m.peer.id)}.priv.txt`,
      });
    }
    setReveal({ title: t(titleKey, { name: m.peer.name ?? m.peer.id }), blocks });
  };

  if (users.isLoading) {
    return <div className="text-sm text-muted-foreground">{t('common.loading')}</div>;
  }
  if (!user) {
    return (
      <Card>
        <CardHeader>
          <CardTitle>{t('userDetail.notFoundTitle')}</CardTitle>
          <CardDescription>
            {t('userDetail.notFoundDescription', { name: decoded })}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Link to="/users" className={buttonVariants({ variant: 'outline' })}>
            <ArrowLeft className="mr-2 h-4 w-4" />
            {t('userDetail.backToUsers')}
          </Link>
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="grid gap-4">
      <div className="flex items-center justify-between">
        <div>
          <Link
            to="/users"
            className="inline-flex items-center text-xs text-muted-foreground hover:underline"
          >
            <ArrowLeft className="mr-1 h-3.5 w-3.5" />
            {t('userDetail.backToUsers')}
          </Link>
          <h1 className="mt-1 text-xl font-semibold tracking-tight">{user.name}</h1>
          <p className="text-sm text-muted-foreground">{t('userDetail.subtitle')}</p>
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-2 xl:grid-cols-3">
        <ProtocolCard
          title={t('userDetail.shadowsocks.title')}
          subtitle={t('userDetail.shadowsocks.subtitle')}
          enabled={user.ss_enabled}
          metaRows={
            user.ss_enabled
              ? [
                  [t('userDetail.shadowsocks.meta.userId'), user.id],
                  [t('userDetail.shadowsocks.meta.created'), formatTimestamp(user.created_at)],
                  [t('userDetail.shadowsocks.meta.sip002'), ssDetail.data?.url ?? '—'],
                ]
              : []
          }
          footer={
            user.ss_enabled
              ? (
                  <div className="grid gap-2">
                    <SsPortRow
                      userId={user.id}
                      userName={user.name}
                      slots={ssStatus.data?.slots ?? null}
                      defaultPort={ssStatus.data?.listen_port ?? null}
                      disabled={ssUnavailable}
                    />
                    <SsRateRow userId={user.id} disabled={ssUnavailable} />
                  </div>
                )
              : null
          }
          actionLabel={
            user.ss_enabled
              ? t('userDetail.shadowsocks.rotate')
              : t('userDetail.shadowsocks.enable')
          }
          onToggle={(next) => {
            if (next && !user.ss_enabled) {
              enableSs.mutate(user.id, {
                onSuccess: (m) => showSs(m, 'created'),
                onError: (e) => toaster.error(t('userDetail.toasts.enableSsFailed'), e.message),
              });
            }
            else if (!next && user.ss_enabled) {
              if (!window.confirm(t('userDetail.shadowsocks.confirmDisable')))
                return;
              disableSs.mutate(user.id, {
                onError: (e) => toaster.error(t('userDetail.toasts.disableSsFailed'), e.message),
              });
            }
          }}
          onAction={() => {
            if (!user.ss_enabled)
              return;
            if (!window.confirm(t('userDetail.shadowsocks.confirmRotate')))
              return;
            rotateSs.mutate(user.id, {
              onSuccess: (m) => showSs(m, 'rotated'),
              onError: (e) => toaster.error(t('userDetail.toasts.rotateFailed'), e.message),
            });
          }}
          actionPending={enableSs.isPending || rotateSs.isPending}
          togglePending={ssUnavailable || enableSs.isPending || disableSs.isPending}
          actionDisabled={ssUnavailable}
          pausedNotice={ssPaused ? t('userDetail.paused') : undefined}
        />

        <ProtocolCard
          title={t('userDetail.wireguard.title')}
          subtitle={t('userDetail.wireguard.subtitle')}
          enabled={user.wg_enabled}
          metaRows={
            user.wg_enabled
              ? [
                  [t('userDetail.wireguard.meta.peerId'), wgDetail.data?.id ?? '—'],
                  [t('userDetail.wireguard.meta.allowedIp'), wgDetail.data?.allowed_ip ?? '—'],
                  [t('userDetail.wireguard.meta.endpoint'), wgDetail.data?.endpoint ?? '—'],
                  [t('userDetail.wireguard.meta.publicKey'), wgDetail.data?.public_key ?? '—'],
                  [
                    t('userDetail.wireguard.meta.lastHandshake'),
                    formatRelativeSeconds(wgDetail.data?.last_handshake_secs ?? null),
                  ],
                  [
                    t('userDetail.wireguard.meta.traffic'),
                    `${formatBytes(wgDetail.data?.rx_bytes ?? 0)} ↓ / ${formatBytes(wgDetail.data?.tx_bytes ?? 0)} ↑`,
                  ],
                ]
              : []
          }
          footer={
            user.wg_enabled
              ? (
                  <WgRateRow userId={user.id} disabled={wgUnavailable} />
                )
              : null
          }
          actionLabel={
            user.wg_enabled ? t('userDetail.wireguard.rotate') : t('userDetail.wireguard.enable')
          }
          onToggle={(next) => {
            if (next && !user.wg_enabled) {
              enableWg.mutate(
                { id: user.id },
                {
                  onSuccess: (m) => showWg(m, 'created'),
                  onError: (e) => toaster.error(t('userDetail.toasts.enableWgFailed'), e.message),
                },
              );
            }
            else if (!next && user.wg_enabled) {
              if (!window.confirm(t('userDetail.wireguard.confirmDisable')))
                return;
              disableWg.mutate(user.id, {
                onError: (e) => toaster.error(t('userDetail.toasts.disableWgFailed'), e.message),
              });
            }
          }}
          onAction={() => {
            if (!user.wg_enabled)
              return;
            if (!window.confirm(t('userDetail.wireguard.confirmRotate')))
              return;
            rotateWg.mutate(
              { id: user.id },
              {
                onSuccess: (m) => showWg(m, 'rotated'),
                onError: (e) => toaster.error(t('userDetail.toasts.rotateFailed'), e.message),
              },
            );
          }}
          actionPending={enableWg.isPending || rotateWg.isPending}
          togglePending={wgUnavailable || enableWg.isPending || disableWg.isPending}
          actionDisabled={wgUnavailable}
          pausedNotice={wgPaused ? t('userDetail.paused') : undefined}
        />

        <ProtocolCard
          title={t('userDetail.proxy.title')}
          subtitle={t('userDetail.proxy.subtitle')}
          enabled={user.proxy_enabled}
          metaRows={
            user.proxy_enabled
              ? [
                  [t('userDetail.proxy.meta.username'), proxyDetail.data?.username ?? '—'],
                  [t('userDetail.proxy.meta.socks5'), proxyDetail.data?.socks5_url ?? '—'],
                  [t('userDetail.proxy.meta.http'), proxyDetail.data?.http_url ?? '—'],
                ]
              : []
          }
          actionLabel={
            user.proxy_enabled ? t('userDetail.proxy.rotate') : t('userDetail.proxy.enable')
          }
          onToggle={(next) => {
            if (next && !user.proxy_enabled) {
              enableProxy.mutate(user.id, {
                onSuccess: (m) => showProxy(m, 'created'),
                onError: (e) => toaster.error(t('userDetail.toasts.enableProxyFailed'), e.message),
              });
            }
            else if (!next && user.proxy_enabled) {
              if (!window.confirm(t('userDetail.proxy.confirmDisable')))
                return;
              disableProxy.mutate(user.id, {
                onError: (e) =>
                  toaster.error(t('userDetail.toasts.disableProxyFailed'), e.message),
              });
            }
          }}
          onAction={() => {
            if (!user.proxy_enabled)
              return;
            if (!window.confirm(t('userDetail.proxy.confirmRotate')))
              return;
            rotateProxy.mutate(user.id, {
              onSuccess: (m) => showProxy(m, 'rotated'),
              onError: (e) => toaster.error(t('userDetail.toasts.rotateFailed'), e.message),
            });
          }}
          actionPending={enableProxy.isPending || rotateProxy.isPending}
          togglePending={proxyUnavailable || enableProxy.isPending || disableProxy.isPending}
          actionDisabled={proxyUnavailable}
          pausedNotice={proxyPaused ? t('userDetail.paused') : undefined}
        />
      </div>

      {!user.wg_enabled && !wgUnavailable
        ? (
            <ImportWgKeyCard
              userId={user.id}
              pending={enableWg.isPending}
              onSubmit={(public_key) =>
                enableWg.mutate(
                  { id: user.id, body: { public_key } },
                  {
                    onSuccess: (m) => showWg(m, 'created'),
                    onError: (e) => toaster.error(t('userDetail.toasts.enableWgFailed'), e.message),
                  },
                )}
            />
          )
        : null}

      <ExpiryCard userId={user.id} expiresAt={user.expires_at ?? null} readOnly={user.source === 'control'} />

      <Card className="border-destructive/40">
        <CardHeader>
          <CardTitle className="text-base text-destructive">
            {t('userDetail.danger.title')}
          </CardTitle>
          <CardDescription>{t('userDetail.danger.description')}</CardDescription>
        </CardHeader>
        <CardContent>
          <Button
            variant="destructive"
            size="sm"
            disabled={deleteUser.isPending}
            onClick={() => {
              if (!window.confirm(t('userDetail.danger.confirm', { name: user.name })))
                return;
              deleteUser.mutate(user.id, {
                onSuccess: () => navigate({ to: '/users', replace: true }),
                onError: (e) => toaster.error(t('userDetail.toasts.deleteFailed'), e.message),
              });
            }}
          >
            <Trash2 className="mr-2 h-4 w-4" />
            {t('userDetail.danger.button')}
          </Button>
        </CardContent>
      </Card>

      {reveal
        ? (
            <SecretReveal
              open
              onClose={() => setReveal(null)}
              title={reveal.title}
              blocks={reveal.blocks}
            />
          )
        : null}
    </div>
  );
}

interface ProtocolCardProps {
  title: string;
  subtitle: string;
  enabled: boolean;
  metaRows: Array<[string, string]>;
  actionLabel: string;
  onToggle: (next: boolean) => void;
  onAction: () => void;
  actionPending: boolean;
  togglePending: boolean;
  actionDisabled?: boolean;
  /**
   * Optional inline notice rendered inside the card body, e.g. when the
   * driver is loaded but its preconditions aren't yet met.
   */
  pausedNotice?: string;
  /** Extra content rendered inside the card body, beneath metaRows. */
  footer?: ReactNode;
}

function ProtocolCard({
  title,
  subtitle,
  enabled,
  metaRows,
  actionLabel,
  onToggle,
  onAction,
  actionPending,
  togglePending,
  actionDisabled = false,
  pausedNotice,
  footer,
}: ProtocolCardProps) {
  const { t } = useTranslation();
  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between space-y-0">
        <div>
          <CardTitle className="flex items-center gap-2 text-base">
            <KeyRound className="h-4 w-4" />
            {title}
            {enabled
              ? (
                  <Badge variant="success">{t('common.badgeOn')}</Badge>
                )
              : (
                  <Badge variant="muted">{t('common.badgeOff')}</Badge>
                )}
          </CardTitle>
          <CardDescription>{subtitle}</CardDescription>
        </div>
        <Switch
          checked={enabled}
          onCheckedChange={onToggle}
          disabled={togglePending}
          aria-label={t('userDetail.toggleAria', { title })}
        />
      </CardHeader>
      <CardContent className="grid gap-3">
        {pausedNotice
          ? (
              <div className="rounded-md border border-amber-300 bg-amber-50 p-3 text-xs text-amber-900 dark:border-amber-500/40 dark:bg-amber-500/10 dark:text-amber-200">
                {pausedNotice}
              </div>
            )
          : null}
        {metaRows.length > 0
          ? (
              <dl className="grid gap-1 text-sm">
                {metaRows.map(([k, v]) => (
                  <div key={k} className="grid grid-cols-[140px_1fr] items-baseline gap-2">
                    <dt className="text-xs uppercase tracking-wide text-muted-foreground">{k}</dt>
                    <dd className="break-all font-mono text-xs text-foreground/90">{v}</dd>
                  </div>
                ))}
              </dl>
            )
          : (
              <p className="text-sm text-muted-foreground">{t('userDetail.notEnabled')}</p>
            )}
        {footer ?? null}
        {enabled
          ? (
              <Button
                variant="outline"
                size="sm"
                onClick={onAction}
                disabled={actionPending || actionDisabled}
              >
                <RefreshCw className={`mr-2 h-3.5 w-3.5 ${actionPending ? 'animate-spin' : ''}`} />
                {actionPending ? t('userDetail.working') : actionLabel}
              </Button>
            )
          : null}
      </CardContent>
    </Card>
  );
}

interface SsPortRowProps {
  userId: string;
  userName: string;
  /** Listener slots snapshot. `null` while the status query is loading. */
  slots: SsSlot[] | null;
  /** Configured default port; `null` when the SS status hasn't loaded yet. */
  defaultPort: number | null;
  /** SS driver is absent or otherwise unavailable on the server. */
  disabled: boolean;
}

/**
 * Per-user Shadowsocks port row inside the SS protocol card.
 *
 * Read-only by default; clicking "Override" enters an editable mode
 * that requires a successful POST /api/ss/users/:id/port-preflight
 * against the chosen port before "Save" lights up. Save persists via
 * PUT /api/users/:id/ss/port (`{ port }` or `{ port: null }`) and the
 * driver reconciler is poked server-side to make the listener slot
 * converge before the next /api/ss/status read returns.
 *
 * Exported so component-level Vitest cases can mount it without the
 * full UserDetailPage harness.
 */
export function SsPortRow({
  userId,
  userName,
  slots,
  defaultPort,
  disabled,
}: SsPortRowProps) {
  const { t } = useTranslation();
  const toaster = useToaster();
  const preflight = useSsPortPreflightMutation();
  const savePort = useUpdateUserSsPortMutation();

  // Effective port = the slot the user currently sits in. When slots
  // aren't available (driver stopped, status loading, etc.) we cannot
  // determine the override; surface `unknown` and render "Default"
  // without a numeric so the row still makes sense to the operator.
  const currentPort = useMemo<number | null | 'unknown'>(() => {
    if (!slots)
      return 'unknown';
    const hit = slots.find((slot) => slot.users.includes(userName));
    if (!hit)
      return 'unknown';
    if (defaultPort != null && hit.port === defaultPort)
      return null;
    return hit.port;
  }, [slots, userName, defaultPort]);

  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState('');
  const [lastPreflightedPort, setLastPreflightedPort] = useState<number | null>(null);
  const [status, setStatus] = useState<PortStatus>({ kind: 'idle' });

  const draftPort = parsePort(draft);
  const saveReady = draftPort !== null
    && lastPreflightedPort === draftPort
    && status.kind === 'ok';

  const beginEdit = () => {
    setEditing(true);
    const seed = currentPort && currentPort !== 'unknown' ? String(currentPort) : '';
    setDraft(seed);
    setLastPreflightedPort(null);
    setStatus({ kind: 'idle' });
  };

  const cancelEdit = () => {
    setEditing(false);
    setDraft('');
    setLastPreflightedPort(null);
    setStatus({ kind: 'idle' });
  };

  const onPreflight = () => {
    if (draftPort === null) {
      setStatus({ kind: 'invalid', message: t('userDetail.shadowsocks.ssPortInvalidInput') });
      return;
    }
    preflight.mutate(
      { id: userId, body: { port: draftPort } },
      {
        onSuccess: () => {
          setLastPreflightedPort(draftPort);
          setStatus({ kind: 'ok' });
        },
        onError: (err) => {
          setLastPreflightedPort(null);
          if (err.status === 409) {
            setStatus({ kind: 'conflict' });
            return;
          }
          if (err.status === 400) {
            setStatus({ kind: 'invalid', message: err.code ?? err.message });
            return;
          }
          if (err.status === 503) {
            setStatus({ kind: 'probeError', message: err.code ?? err.message });
            return;
          }
          setStatus({ kind: 'unknownError', message: err.code ?? err.message });
        },
      },
    );
  };

  const onSave = () => {
    if (!saveReady || draftPort === null)
      return;
    savePort.mutate(
      { id: userId, body: { port: draftPort } },
      {
        onSuccess: () => {
          toaster.success(t('userDetail.shadowsocks.ssPortSaved'));
          cancelEdit();
        },
        onError: (err) => {
          // Conflict racing the preflight is the realistic failure;
          // surface it in-line so the operator can pick another port.
          if (err.status === 409) {
            setLastPreflightedPort(null);
            setStatus({ kind: 'conflict' });
            return;
          }
          if (err.status === 400) {
            setLastPreflightedPort(null);
            setStatus({ kind: 'invalid', message: err.code ?? err.message });
            return;
          }
          toaster.error(
            t('userDetail.shadowsocks.ssPortSaveFailed'),
            err.code ?? err.message,
          );
        },
      },
    );
  };

  const onClear = () => {
    savePort.mutate(
      { id: userId, body: { port: null } },
      {
        onSuccess: () => {
          toaster.success(t('userDetail.shadowsocks.ssPortSaved'));
          cancelEdit();
        },
        onError: (err) =>
          toaster.error(
            t('userDetail.shadowsocks.ssPortSaveFailed'),
            err.code ?? err.message,
          ),
      },
    );
  };

  const display = renderCurrentPort(currentPort, defaultPort, t);
  const inputId = `ss-port-${userId}`;

  return (
    <div
      data-testid="ss-port-row"
      className="grid gap-2 rounded-md border border-border/60 bg-muted/30 p-3"
    >
      <div className="flex items-center justify-between gap-2">
        <div className="grid gap-0.5">
          <span className="text-xs uppercase tracking-wide text-muted-foreground">
            {t('userDetail.shadowsocks.meta.port')}
          </span>
          <span className="font-mono text-sm text-foreground/90">{display}</span>
        </div>
        {editing
          ? null
          : (
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={disabled}
                onClick={beginEdit}
              >
                {t('userDetail.shadowsocks.ssPortOverride')}
              </Button>
            )}
      </div>

      {editing
        ? (
            <div className="grid gap-2">
              <Label htmlFor={inputId} className="sr-only">
                {t('userDetail.shadowsocks.ssPortInputLabel')}
              </Label>
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  id={inputId}
                  type="number"
                  inputMode="numeric"
                  min={1}
                  max={65535}
                  value={draft}
                  className="w-32 font-mono"
                  aria-label={t('userDetail.shadowsocks.ssPortInputAria')}
                  onChange={(e) => {
                    setDraft(e.target.value);
                    // Editing invalidates the previous preflight result;
                    // saveReady must demand a fresh probe against the
                    // new value.
                    if (lastPreflightedPort !== null) {
                      setLastPreflightedPort(null);
                      setStatus({ kind: 'idle' });
                    }
                  }}
                />
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={preflight.isPending || savePort.isPending || draftPort === null}
                  onClick={onPreflight}
                >
                  {preflight.isPending
                    ? t('userDetail.working')
                    : t('userDetail.shadowsocks.ssPortTestBind')}
                </Button>
                <Button
                  type="button"
                  size="sm"
                  disabled={!saveReady || savePort.isPending}
                  onClick={onSave}
                >
                  {savePort.isPending
                    ? t('userDetail.working')
                    : t('userDetail.shadowsocks.ssPortSave')}
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  disabled={savePort.isPending}
                  onClick={cancelEdit}
                >
                  {t('userDetail.shadowsocks.ssPortCancel')}
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  disabled={savePort.isPending}
                  onClick={onClear}
                >
                  {t('userDetail.shadowsocks.ssPortClear')}
                </Button>
              </div>
              <SsPortStatus status={status} />
            </div>
          )
        : null}
    </div>
  );
}

interface SsRateRowProps {
  userId: string;
  /** SS driver is absent or otherwise unavailable on the server. */
  disabled: boolean;
}

/**
 * Per-user Shadowsocks rate row inside the SS protocol card.
 *
 * Reads the persisted rate via GET /api/users/:id/ss/rate (0 = unlimited)
 * and writes it back via PUT with `{ kbps }`. Range is hard-clamped at the
 * server to `0..=1_000_000`; we surface the same range as inline validation
 * so the operator gets feedback before submit.
 *
 * Exported so component-level Vitest cases can mount it without the
 * full UserDetailPage harness.
 */
export function SsRateRow({ userId, disabled }: SsRateRowProps) {
  const { t } = useTranslation();
  const toaster = useToaster();
  const rateQuery = useUserSsRateQuery(userId);
  const saveRate = useUpdateUserSsRateMutation();

  const persisted = rateQuery.data?.kbps ?? 0;
  const [draft, setDraft] = useState<string>(() => String(persisted));
  const [touched, setTouched] = useState(false);

  // Resync the draft when the upstream value changes (another tab saved,
  // refetch landed). Only when the operator hasn't started editing.
  /* eslint-disable react/set-state-in-effect */
  useEffect(() => {
    if (!touched)
      setDraft(String(persisted));
  }, [persisted, touched]);
  /* eslint-enable react/set-state-in-effect */

  const draftKbps = parseRate(draft);
  const invalid = draft.trim() !== '' && draftKbps === null;
  const inFlight = saveRate.isPending;
  const inputId = `ss-rate-${userId}`;
  const dirty = draftKbps !== null && draftKbps !== persisted;

  const onSave = () => {
    if (draftKbps === null)
      return;
    saveRate.mutate(
      { id: userId, kbps: draftKbps },
      {
        onSuccess: () => {
          toaster.success(t('userDetail.shadowsocks.ssRateSaved'));
          setTouched(false);
        },
        onError: (err) =>
          toaster.error(
            t('userDetail.shadowsocks.ssRateSaveFailed'),
            err.code ?? err.message,
          ),
      },
    );
  };

  const display = persisted === 0
    ? t('userDetail.shadowsocks.ssRateUnlimitedWithSentinel')
    : String(persisted);

  return (
    <div
      data-testid="ss-rate-row"
      className="grid gap-2 rounded-md border border-border/60 bg-muted/30 p-3"
    >
      <div className="grid gap-0.5">
        <span className="text-xs uppercase tracking-wide text-muted-foreground">
          {t('userDetail.shadowsocks.ssRateLabel')}
        </span>
        <span className="font-mono text-sm text-foreground/90">{display}</span>
      </div>
      <div className="grid gap-2">
        <Label htmlFor={inputId} className="sr-only">
          {t('userDetail.shadowsocks.ssRateInputAria')}
        </Label>
        <div className="flex flex-wrap items-center gap-2">
          <Input
            id={inputId}
            type="number"
            inputMode="numeric"
            min={0}
            max={1000000}
            step={1}
            value={draft}
            className="w-32 font-mono"
            aria-label={t('userDetail.shadowsocks.ssRateInputAria')}
            disabled={disabled || inFlight}
            onChange={(e) => {
              setDraft(e.target.value);
              setTouched(true);
            }}
          />
          <Button
            type="button"
            size="sm"
            disabled={disabled || inFlight || invalid || !dirty}
            onClick={onSave}
          >
            {inFlight ? t('userDetail.working') : t('userDetail.shadowsocks.ssRateSave')}
          </Button>
        </div>
        {invalid
          ? (
              <p className="text-xs text-destructive" role="alert">
                {t('userDetail.shadowsocks.ssRateInvalidInput')}
              </p>
            )
          : (
              <p className="text-xs text-muted-foreground">
                {t('userDetail.shadowsocks.ssRateInputHint')}
              </p>
            )}
      </div>
    </div>
  );
}

function parseRate(input: string): number | null {
  const trimmed = input.trim();
  if (!trimmed)
    return null;
  if (!/^\d+$/.test(trimmed))
    return null;
  const value = Number.parseInt(trimmed, 10);
  if (!Number.isFinite(value) || value < 0 || value > 1_000_000)
    return null;
  return value;
}

interface WgRateRowProps {
  userId: string;
  /** WG driver is absent or otherwise unavailable on the server. */
  disabled: boolean;
}

/**
 * Per-user WireGuard rate row inside the WG protocol card.
 *
 * Mirrors `SsRateRow`: reads the persisted rate via GET /api/users/:id/wg/rate
 * (0 = unlimited) and writes it back via PUT with `{ kbps }`. Range is
 * hard-clamped at the server to `0..=1_000_000`; the same range surfaces
 * here as inline validation so the operator gets feedback before submit.
 *
 * Exported so component-level Vitest cases can mount it without the
 * full UserDetailPage harness.
 */
export function WgRateRow({ userId, disabled }: WgRateRowProps) {
  const { t } = useTranslation();
  const toaster = useToaster();
  const rateQuery = useUserWgRateQuery(userId);
  const saveRate = useUpdateUserWgRateMutation();

  const persisted = rateQuery.data?.kbps ?? 0;
  const [draft, setDraft] = useState<string>(() => String(persisted));
  const [touched, setTouched] = useState(false);

  /* eslint-disable react/set-state-in-effect */
  useEffect(() => {
    if (!touched)
      setDraft(String(persisted));
  }, [persisted, touched]);
  /* eslint-enable react/set-state-in-effect */

  const draftKbps = parseRate(draft);
  const invalid = draft.trim() !== '' && draftKbps === null;
  const inFlight = saveRate.isPending;
  const inputId = `wg-rate-${userId}`;
  const dirty = draftKbps !== null && draftKbps !== persisted;

  const onSave = () => {
    if (draftKbps === null)
      return;
    saveRate.mutate(
      { id: userId, kbps: draftKbps },
      {
        onSuccess: () => {
          toaster.success(t('userDetail.wireguard.wgRateSaved'));
          setTouched(false);
        },
        onError: (err) =>
          toaster.error(
            t('userDetail.wireguard.wgRateSaveFailed'),
            err.code ?? err.message,
          ),
      },
    );
  };

  const display = persisted === 0
    ? t('userDetail.wireguard.wgRateUnlimitedWithSentinel')
    : String(persisted);

  return (
    <div
      data-testid="wg-rate-row"
      className="grid gap-2 rounded-md border border-border/60 bg-muted/30 p-3"
    >
      <div className="grid gap-0.5">
        <span className="text-xs uppercase tracking-wide text-muted-foreground">
          {t('userDetail.wireguard.wgRateLabel')}
        </span>
        <span className="font-mono text-sm text-foreground/90">{display}</span>
      </div>
      <div className="grid gap-2">
        <Label htmlFor={inputId} className="sr-only">
          {t('userDetail.wireguard.wgRateInputAria')}
        </Label>
        <div className="flex flex-wrap items-center gap-2">
          <Input
            id={inputId}
            type="number"
            inputMode="numeric"
            min={0}
            max={1000000}
            step={1}
            value={draft}
            className="w-32 font-mono"
            aria-label={t('userDetail.wireguard.wgRateInputAria')}
            disabled={disabled || inFlight}
            onChange={(e) => {
              setDraft(e.target.value);
              setTouched(true);
            }}
          />
          <Button
            type="button"
            size="sm"
            disabled={disabled || inFlight || invalid || !dirty}
            onClick={onSave}
          >
            {inFlight ? t('userDetail.working') : t('userDetail.wireguard.wgRateSave')}
          </Button>
        </div>
        {invalid
          ? (
              <p className="text-xs text-destructive" role="alert">
                {t('userDetail.wireguard.wgRateInvalidInput')}
              </p>
            )
          : (
              <p className="text-xs text-muted-foreground">
                {t('userDetail.wireguard.wgRateInputHint')}
              </p>
            )}
      </div>
    </div>
  );
}

type PortStatus
  = | { kind: 'idle' }
    | { kind: 'ok' }
    | { kind: 'conflict' }
    | { kind: 'invalid'; message: string }
    | { kind: 'probeError'; message: string }
    | { kind: 'unknownError'; message: string };

function renderCurrentPort(
  current: number | null | 'unknown',
  defaultPort: number | null,
  t: (key: string, values?: Record<string, unknown>) => string,
): string {
  if (current === 'unknown')
    return t('userDetail.shadowsocks.ssPortDefault');
  if (current === null) {
    return defaultPort != null
      ? t('userDetail.shadowsocks.ssPortDefaultWithValue', { port: defaultPort })
      : t('userDetail.shadowsocks.ssPortDefault');
  }
  return String(current);
}

function SsPortStatus({ status }: { status: PortStatus }) {
  const { t } = useTranslation();
  if (status.kind === 'idle')
    return null;
  if (status.kind === 'ok') {
    return (
      <p
        className="inline-flex items-center gap-1 text-xs text-emerald-700 dark:text-emerald-300"
        role="status"
      >
        <Check className="h-3.5 w-3.5" />
        {t('userDetail.shadowsocks.ssPortPreflightOk')}
      </p>
    );
  }
  if (status.kind === 'conflict') {
    return (
      <p className="text-xs text-destructive" role="alert">
        {t('userDetail.shadowsocks.ssPortPreflightConflict')}
      </p>
    );
  }
  if (status.kind === 'invalid') {
    return (
      <p className="text-xs text-destructive" role="alert">
        {t('userDetail.shadowsocks.ssPortPreflightInvalid', { message: status.message })}
      </p>
    );
  }
  if (status.kind === 'probeError') {
    return (
      <p
        className="text-xs text-amber-700 dark:text-amber-300"
        role="alert"
      >
        {t('userDetail.shadowsocks.ssPortPreflightProbeError', { message: status.message })}
      </p>
    );
  }
  return (
    <p className="text-xs text-destructive" role="alert">
      {status.message}
    </p>
  );
}

function parsePort(input: string): number | null {
  const trimmed = input.trim();
  if (!trimmed)
    return null;
  if (!/^\d+$/.test(trimmed))
    return null;
  const value = Number.parseInt(trimmed, 10);
  if (!Number.isFinite(value) || value < 1 || value > 65535)
    return null;
  return value;
}

interface ExpiryCardProps {
  userId: string;
  expiresAt: number | null;
  readOnly: boolean;
}

/**
 * Renders the user's expiry status and (for Local-source rows) lets the
 * operator pick a new date or clear the existing one. The HTML5 date
 * input is intentionally date-only — the API stores epoch seconds but
 * sub-day precision adds UI complexity that the soft-disable semantics
 * don't actually need.
 *
 * Exported so component-level Vitest cases can mount it directly
 * without dragging in the full user-detail route + auth provider.
 */
export function ExpiryCard({ userId, expiresAt, readOnly }: ExpiryCardProps) {
  const toaster = useToaster();
  const { t } = useTranslation();
  const updateUser = useUpdateUserMutation();
  const [pending, setPending] = useState<'save' | 'clear' | null>(null);
  // `expiresAt != null` (loose equality) is intentional: an epoch-zero
  // deadline is a valid past date that must render as "expired", but a
  // plain truthy check would treat 0 as "no expiry" and skip the
  // formatting branch entirely.
  const hasDeadline = expiresAt != null;
  const initial = hasDeadline ? epochToDateInput(expiresAt) : '';
  const [draft, setDraft] = useState(initial);

  // Resync the draft when the upstream value changes (another tab
  // saved, the row was refreshed, etc.). Mid-edit local changes are
  // preserved between renders because this only fires on `initial`
  // transitions, not every render.
  /* eslint-disable react/set-state-in-effect */
  useEffect(() => {
    setDraft(initial);
  }, [initial]);
  /* eslint-enable react/set-state-in-effect */

  // Snapshot "now" at mount so the comparison is pure across renders.
  // The user-detail page reloads on navigation anyway, so a tab left
  // open across an expiry boundary will refresh on the next visit.
  const [nowSnapshot] = useState(() => Math.floor(Date.now() / 1000));
  const isExpired = hasDeadline && expiresAt <= nowSnapshot;
  const summary = hasDeadline
    ? t(isExpired ? 'userDetail.expiry.expiredAt' : 'userDetail.expiry.activeUntil', {
        when: formatTimestamp(expiresAt),
      })
    : t('userDetail.expiry.none');

  const onSave = () => {
    const target = endOfDayEpoch(draft);
    setPending('save');
    updateUser.mutate(
      { id: userId, body: { expires_at: target } },
      {
        onSuccess: () => toaster.success(t('userDetail.expiry.toasts.updated')),
        onError: (e) => toaster.error(t('userDetail.expiry.toasts.failed'), e.message),
        onSettled: () => setPending(null),
      },
    );
  };

  const onClear = () => {
    setPending('clear');
    setDraft('');
    updateUser.mutate(
      { id: userId, body: { expires_at: null } },
      {
        onSuccess: () => toaster.success(t('userDetail.expiry.toasts.cleared')),
        onError: (e) => toaster.error(t('userDetail.expiry.toasts.failed'), e.message),
        onSettled: () => setPending(null),
      },
    );
  };

  const inputId = `expires-at-${userId}`;
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{t('userDetail.expiry.title')}</CardTitle>
        <CardDescription>{t('userDetail.expiry.description')}</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        <p className="text-sm text-muted-foreground">{summary}</p>
        <div className="grid gap-2">
          <Label htmlFor={inputId}>{t('userDetail.expiry.label')}</Label>
          <Input
            id={inputId}
            type="date"
            value={draft}
            disabled={readOnly || pending !== null}
            onChange={(e) => setDraft(e.target.value)}
          />
          <p className="text-xs text-muted-foreground">
            {readOnly ? t('userDetail.expiry.readonly') : t('userDetail.expiry.help')}
          </p>
        </div>
        {!readOnly
          ? (
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  size="sm"
                  onClick={onSave}
                  disabled={pending !== null || draft === initial}
                >
                  {pending === 'save'
                    ? t('userDetail.expiry.saving')
                    : t('userDetail.expiry.save')}
                </Button>
                {hasDeadline
                  ? (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        onClick={onClear}
                        disabled={pending !== null}
                      >
                        {t('userDetail.expiry.clear')}
                      </Button>
                    )
                  : null}
              </div>
            )
          : null}
      </CardContent>
    </Card>
  );
}

function epochToDateInput(epoch: number): string {
  const d = new Date(epoch * 1000);
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

/**
 * Convert a `YYYY-MM-DD` date-input value to UTC epoch seconds at the
 * end of that calendar day in the browser's local timezone. Empty
 * string maps to `null` so callers can treat it as "clear".
 */
function endOfDayEpoch(date: string): number | null {
  if (!date)
    return null;
  const [y, m, d] = date.split('-').map(Number);
  if (!y || !m || !d)
    return null;
  const eod = new Date(y, m - 1, d, 23, 59, 59, 999);
  return Math.floor(eod.getTime() / 1000);
}

// Validate a base64-encoded WireGuard public key. WG keys are 32 raw
// bytes, which encodes to exactly 44 base64 characters with one
// trailing `=`. Allow either standard or URL-safe alphabet so users can
// paste output from `wg pubkey`, `wg-quick`, etc. without trimming.
function isValidBase64Wgkey(raw: string): boolean {
  const trimmed = raw.trim();
  if (trimmed.length !== 44 || !trimmed.endsWith('='))
    return false;
  return /^[\w+/-]{43}=$/.test(trimmed);
}

interface ImportWgKeyCardProps {
  userId: string;
  pending: boolean;
  onSubmit: (publicKey: string) => void;
}

function ImportWgKeyCard({ userId, pending, onSubmit }: ImportWgKeyCardProps) {
  const { t } = useTranslation();
  const [value, setValue] = useState('');
  const isValid = isValidBase64Wgkey(value);
  const inputId = `wg-import-${userId}`;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{t('userDetail.wireguard.importKey.title')}</CardTitle>
        <CardDescription>{t('userDetail.wireguard.importKey.description')}</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        <div className="grid gap-2">
          <Label htmlFor={inputId}>{t('userDetail.wireguard.meta.publicKey')}</Label>
          <Input
            id={inputId}
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder={t('userDetail.wireguard.importKey.placeholder')}
            className="font-mono"
            spellCheck={false}
            autoComplete="off"
          />
          {value && !isValid
            ? (
                <p className="text-xs text-destructive">
                  {t('userDetail.wireguard.importKey.invalid')}
                </p>
              )
            : null}
        </div>
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={!isValid || pending}
          onClick={() => {
            if (!isValid)
              return;
            onSubmit(value.trim());
            setValue('');
          }}
          className="justify-self-start"
        >
          {pending ? t('userDetail.working') : t('userDetail.wireguard.importKey.submit')}
        </Button>
      </CardContent>
    </Card>
  );
}

function slug(s: string): string {
  return s.replace(/[^\w-]+/g, '_').slice(0, 64);
}

function buildClientWgConf(m: UserWgEnabled): string {
  const lines = ['[Interface]'];
  if (m.secrets?.private_key) {
    lines.push(`PrivateKey = ${m.secrets.private_key}`);
  }
  else {
    lines.push('# PrivateKey = <keep your local private key here>');
  }
  lines.push(`Address = ${m.peer.allowed_ip}`);
  lines.push('');
  lines.push('[Peer]');
  lines.push(`PublicKey = ${m.peer.public_key}`);
  if (m.secrets?.preshared_key)
    lines.push(`PresharedKey = ${m.secrets.preshared_key}`);
  lines.push('AllowedIPs = 0.0.0.0/0, ::/0');
  if (m.peer.endpoint)
    lines.push(`Endpoint = ${m.peer.endpoint}`);
  if (m.peer.keepalive)
    lines.push(`PersistentKeepalive = ${m.peer.keepalive}`);
  return `${lines.join('\n')}\n`;
}

export default UserDetailPage;
