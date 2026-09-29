// WG-002 S3 — peer-collection card on the user detail page.
//
// Replaces the legacy single-peer WireGuard block. Each user can hold
// up to `max_peers_per_user` peers (cap enforced server-side, exposed
// to the UI via the 409 `wg-max-peers-exceeded` body). The card is the
// admin entry point for add / rotate / delete / label / per-peer rate
// operations; the original single-peer hooks remain on api.ts for
// callers that only want a first-peer summary.

import type { Dispatch, SetStateAction } from 'react';
import type { ApiError } from '@/shared/lib/http';
import type { UserWgEnabled, WgPeer } from '@/shared/types';
import { KeyRound, Pencil, RefreshCw, Trash2 } from 'lucide-react';
import { Fragment, useEffect, useId, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useManagedMode } from '@/features/managed/managed-mode';
import {
  useAddUserWgPeerMutation,
  useDeleteUserWgPeerMutation,
  useDisableUserWgMutation,
  useRotateUserWgPeerMutation,
  useUpdateUserWgPeerLabelMutation,
  useUpdateUserWgPeerRateMutation,
  useUserWgPeerRateQuery,
  useUserWgPeersQuery,
} from '@/features/users/api';
import { QuicTunnelSection } from '@/features/users/components/quic-tunnel-section';
import { Badge } from '@/shared/components/ui/badge';
import { Button } from '@/shared/components/ui/button';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/shared/components/ui/card';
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
import { Switch } from '@/shared/components/ui/switch';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/shared/components/ui/table';
import { useToaster } from '@/shared/components/ui/toast';
import { formatBytes, formatRelativeSeconds } from '@/shared/lib/utils';

interface WgPeerCardProps {
  userId: string;
  wgEnabled: boolean;
  unavailable: boolean;
  paused: boolean;
  onPeerCreated: (m: UserWgEnabled) => void;
  onPeerRotated: (m: UserWgEnabled) => void;
}

export function WgPeerCard({
  userId,
  wgEnabled,
  unavailable,
  paused,
  onPeerCreated,
  onPeerRotated,
}: WgPeerCardProps) {
  const managed = useManagedMode();
  const { t } = useTranslation();
  const toaster = useToaster();

  const peers = useUserWgPeersQuery(userId, { enabled: wgEnabled && !unavailable });
  const peersReadyForDisable = !peers.isLoading && peers.data !== undefined;
  const sorted = useMemo<WgPeer[]>(() => {
    const list = peers.data ?? [];
    // Server returns creation order already; the explicit sort keeps the
    // table stable when downstream cache merges shuffle the array.
    return [...list].sort((a, b) => a.created_at - b.created_at);
  }, [peers.data]);

  const addPeer = useAddUserWgPeerMutation();
  const disableWg = useDisableUserWgMutation();

  const [addOpen, setAddOpen] = useState(false);

  const onSubmitAdd = (body: { public_key?: string; label?: string }) => {
    addPeer.mutate(
      { id: userId, body },
      {
        onSuccess: (m) => {
          setAddOpen(false);
          toaster.success(t('userDetail.wireguard.peers.peerCreatedSuccess'));
          onPeerCreated(m);
        },
        onError: (err) => handleAddError(err, toaster, t),
      },
    );
  };

  const onToggle = (next: boolean) => {
    if (next && !wgEnabled) {
      setAddOpen(true);
      return;
    }
    if (!next && wgEnabled) {
      if (!peersReadyForDisable)
        return;
      const count = sorted.length;
      const msg = t('userDetail.wireguard.confirmDisableWithCount', { count });
      if (!window.confirm(msg))
        return;
      disableWg.mutate(userId, {
        onError: (e) => toaster.error(t('userDetail.toasts.disableWgFailed'), e.message),
      });
    }
  };

  return (
    <Card data-testid="wg-peer-card">
      <CardHeader className="flex flex-row items-start justify-between space-y-0">
        <div>
          <CardTitle className="flex items-center gap-2 text-base">
            <KeyRound className="h-4 w-4" />
            {t('userDetail.wireguard.title')}
            {wgEnabled
              ? (
                  <Badge variant="success">{t('common.badgeOn')}</Badge>
                )
              : (
                  <Badge variant="muted">{t('common.badgeOff')}</Badge>
                )}
          </CardTitle>
          <CardDescription>{t('userDetail.wireguard.subtitle')}</CardDescription>
        </div>
        <Switch
          checked={wgEnabled}
          onCheckedChange={onToggle}
          disabled={
            managed || unavailable
            || addPeer.isPending
            || disableWg.isPending
            || (wgEnabled && !peersReadyForDisable)
          }
          aria-label={t('userDetail.toggleAria', {
            title: t('userDetail.wireguard.title'),
          })}
        />
      </CardHeader>
      <CardContent className="grid gap-3">
        {paused
          ? (
              <div
                className="rounded-md border border-amber-300 bg-amber-50 p-3 text-xs text-amber-900 dark:border-amber-500/40 dark:bg-amber-500/10 dark:text-amber-200"
              >
                {t('userDetail.paused')}
              </div>
            )
          : null}
        {wgEnabled
          ? (
              <WgPeerTable
                userId={userId}
                peers={sorted}
                unavailable={unavailable}
                onAdd={() => setAddOpen(true)}
                onPeerRotated={onPeerRotated}
              />
            )
          : (
              <div className="grid gap-3">
                <p className="text-sm text-muted-foreground">
                  {t('userDetail.wireguard.peers.noPeers')}
                </p>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={managed || unavailable || addPeer.isPending}
                  onClick={() => setAddOpen(true)}
                  className="justify-self-start"
                >
                  {t('userDetail.wireguard.peers.addDevice')}
                </Button>
              </div>
            )}
      </CardContent>

      <WgAddDeviceDialog
        open={addOpen}
        onOpenChange={setAddOpen}
        pending={addPeer.isPending}
        onSubmit={onSubmitAdd}
      />
    </Card>
  );
}

interface WgPeerTableProps {
  userId: string;
  peers: WgPeer[];
  unavailable: boolean;
  onAdd: () => void;
  onPeerRotated: (m: UserWgEnabled) => void;
}

function WgPeerTable({
  userId,
  peers,
  unavailable,
  onAdd,
  onPeerRotated,
}: WgPeerTableProps) {
  const managed = useManagedMode();
  const { t } = useTranslation();

  if (peers.length === 0) {
    return (
      <div className="grid gap-3">
        <p className="text-sm text-muted-foreground" data-testid="wg-peers-empty">
          {t('userDetail.wireguard.peers.noPeers')}
        </p>
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={managed || unavailable}
          onClick={onAdd}
          className="justify-self-start"
        >
          {t('userDetail.wireguard.peers.addDevice')}
        </Button>
      </div>
    );
  }

  return (
    <div className="grid gap-2">
      <div className="flex items-center justify-end">
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={managed || unavailable}
          onClick={onAdd}
        >
          {t('userDetail.wireguard.peers.addDevice')}
        </Button>
      </div>
      <div className="overflow-x-auto rounded-md border border-border/60">
        <Table data-testid="wg-peers-table">
          <TableHeader>
            <TableRow>
              <TableHead>{t('userDetail.wireguard.peers.label')}</TableHead>
              <TableHead>{t('userDetail.wireguard.peers.publicKey')}</TableHead>
              <TableHead>{t('userDetail.wireguard.peers.allowedIp')}</TableHead>
              <TableHead>{t('userDetail.wireguard.peers.lastHandshake')}</TableHead>
              <TableHead>{t('userDetail.wireguard.peers.traffic')}</TableHead>
              <TableHead>{t('userDetail.wireguard.peers.rate')}</TableHead>
              <TableHead className="text-right">
                {t('userDetail.wireguard.peers.actions')}
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {peers.map((peer) => (
              <Fragment key={peer.id}>
                <WgPeerRow
                  userId={userId}
                  peer={peer}
                  unavailable={unavailable}
                  onPeerRotated={onPeerRotated}
                />
                <TableRow
                  data-testid={`wg-peer-tunnel-row-${peer.id}`}
                  className="border-t-0 bg-muted/10"
                >
                  <TableCell colSpan={7} className="p-2">
                    <QuicTunnelSection
                      userId={userId}
                      peer={peer}
                      unavailable={unavailable}
                    />
                  </TableCell>
                </TableRow>
              </Fragment>
            ))}
          </TableBody>
        </Table>
      </div>
    </div>
  );
}

interface WgPeerRowProps {
  userId: string;
  peer: WgPeer;
  unavailable: boolean;
  onPeerRotated: (m: UserWgEnabled) => void;
}

export function WgPeerRow({ userId, peer, unavailable, onPeerRotated }: WgPeerRowProps) {
  const managed = useManagedMode();
  const { t } = useTranslation();
  const toaster = useToaster();
  const deletePeer = useDeleteUserWgPeerMutation();
  const rotatePeer = useRotateUserWgPeerMutation();
  const labelMut = useUpdateUserWgPeerLabelMutation();

  const [editingLabel, setEditingLabel] = useState(false);
  const [labelDraft, setLabelDraft] = useState(peer.label ?? '');
  const labelInputId = useId();

  /* eslint-disable react/set-state-in-effect */
  useEffect(() => {
    if (!editingLabel)
      setLabelDraft(peer.label ?? '');
  }, [peer.label, editingLabel]);
  /* eslint-enable react/set-state-in-effect */

  const onSaveLabel = () => {
    const trimmed = labelDraft.trim();
    if (trimmed.length > 64) {
      toaster.error(
        t('userDetail.wireguard.peers.invalidLabelTitle'),
        t('userDetail.wireguard.peers.invalidLabel'),
      );
      return;
    }
    labelMut.mutate(
      { id: userId, peerId: peer.id, label: trimmed === '' ? null : trimmed },
      {
        onSuccess: () => {
          setEditingLabel(false);
          toaster.success(t('userDetail.wireguard.peers.peerLabelUpdatedSuccess'));
        },
        onError: (err) => {
          if (err.code === 'wg-invalid-label') {
            toaster.error(
              t('userDetail.wireguard.peers.invalidLabelTitle'),
              t('userDetail.wireguard.peers.invalidLabel'),
            );
            return;
          }
          toaster.error(t('userDetail.wireguard.peers.labelUpdateFailed'), err.message);
        },
      },
    );
  };

  const onDelete = () => {
    if (!window.confirm(t('userDetail.wireguard.peers.confirmDelete')))
      return;
    deletePeer.mutate(
      { id: userId, peerId: peer.id },
      {
        onSuccess: () =>
          toaster.success(t('userDetail.wireguard.peers.peerDeletedSuccess')),
        onError: (err) =>
          toaster.error(t('userDetail.wireguard.peers.deletePeerFailed'), err.message),
      },
    );
  };

  const onRotate = () => {
    if (!window.confirm(t('userDetail.wireguard.peers.confirmRotate')))
      return;
    rotatePeer.mutate(
      { id: userId, peerId: peer.id },
      {
        onSuccess: (m) => {
          toaster.success(t('userDetail.wireguard.peers.peerRotatedSuccess'));
          onPeerRotated(m);
        },
        onError: (err) =>
          toaster.error(t('userDetail.wireguard.peers.rotatePeerFailed'), err.message),
      },
    );
  };

  const labelDisplay = peer.label && peer.label.trim() !== ''
    ? peer.label
    : t('userDetail.wireguard.peers.emptyLabel');
  const shortKey = `${peer.public_key.slice(0, 12)}…`;
  const traffic = `${formatBytes(peer.rx_bytes)} ↓ / ${formatBytes(peer.tx_bytes)} ↑`;

  return (
    <TableRow data-testid={`wg-peer-row-${peer.id}`}>
      <TableCell className="align-top">
        {editingLabel
          ? (
              <div className="grid gap-1">
                <Label htmlFor={labelInputId} className="sr-only">
                  {t('userDetail.wireguard.peers.labelInputAria')}
                </Label>
                <Input
                  id={labelInputId}
                  value={labelDraft}
                  onChange={(e) => setLabelDraft(e.target.value)}
                  className="h-8 w-40 text-xs"
                  maxLength={128}
                  aria-label={t('userDetail.wireguard.peers.labelInputAria')}
                />
                <div className="flex gap-1">
                  <Button
                    type="button"
                    size="sm"
                    disabled={managed || labelMut.isPending}
                    onClick={onSaveLabel}
                  >
                    {t('userDetail.wireguard.peers.save')}
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    disabled={labelMut.isPending}
                    onClick={() => {
                      setEditingLabel(false);
                      setLabelDraft(peer.label ?? '');
                    }}
                  >
                    {t('userDetail.wireguard.peers.cancel')}
                  </Button>
                </div>
              </div>
            )
          : (
              <div className="flex items-center gap-1">
                <span className="text-sm" data-testid="wg-peer-label">
                  {labelDisplay}
                </span>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  className="h-7 w-7 p-0"
                  aria-label={t('userDetail.wireguard.peers.edit')}
                  disabled={managed || unavailable}
                  onClick={() => setEditingLabel(true)}
                >
                  <Pencil className="h-3.5 w-3.5" />
                </Button>
              </div>
            )}
      </TableCell>
      <TableCell className="align-top font-mono text-xs">{shortKey}</TableCell>
      <TableCell className="align-top font-mono text-xs">{peer.allowed_ip}</TableCell>
      <TableCell className="align-top text-xs">
        {formatRelativeSeconds(peer.last_handshake_secs ?? null)}
      </TableCell>
      <TableCell className="align-top text-xs">{traffic}</TableCell>
      <TableCell className="align-top">
        <WgPeerRateCell userId={userId} peerId={peer.id} unavailable={unavailable} />
      </TableCell>
      <TableCell className="align-top text-right">
        <div className="inline-flex gap-1">
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={managed || unavailable || rotatePeer.isPending}
            onClick={onRotate}
          >
            <RefreshCw
              className={`mr-1 h-3.5 w-3.5 ${rotatePeer.isPending ? 'animate-spin' : ''}`}
            />
            {t('userDetail.wireguard.peers.rotate')}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="destructive"
            disabled={managed || unavailable || deletePeer.isPending}
            onClick={onDelete}
            aria-label={t('userDetail.wireguard.peers.delete')}
          >
            <Trash2 className="h-3.5 w-3.5" />
          </Button>
        </div>
      </TableCell>
    </TableRow>
  );
}

interface WgPeerRateCellProps {
  userId: string;
  peerId: string;
  unavailable: boolean;
}

export function WgPeerRateCell({ userId, peerId, unavailable }: WgPeerRateCellProps) {
  const managed = useManagedMode();
  const { t } = useTranslation();
  const toaster = useToaster();
  const rateQuery = useUserWgPeerRateQuery(userId, peerId);
  const saveRate = useUpdateUserWgPeerRateMutation();

  const persisted = rateQuery.data?.kbps ?? 0;
  const [draft, setDraft] = useState<string>(() => String(persisted));
  const [touched, setTouched] = useState(false);
  const inputId = useId();

  /* eslint-disable react/set-state-in-effect */
  useEffect(() => {
    if (!touched)
      setDraft(String(persisted));
  }, [persisted, touched]);
  /* eslint-enable react/set-state-in-effect */

  const draftKbps = parseRate(draft);
  const invalid = draft.trim() !== '' && draftKbps === null;
  const dirty = draftKbps !== null && draftKbps !== persisted;
  const inFlight = saveRate.isPending;

  const onSave = () => {
    if (draftKbps === null)
      return;
    saveRate.mutate(
      { id: userId, peerId, kbps: draftKbps },
      {
        onSuccess: () => {
          toaster.success(t('userDetail.wireguard.peers.peerRateSavedSuccess'));
          setTouched(false);
        },
        onError: (err) =>
          toaster.error(
            t('userDetail.wireguard.peers.rateUpdateFailed'),
            err.code ?? err.message,
          ),
      },
    );
  };

  return (
    <div className="grid gap-1" data-testid={`wg-peer-rate-${peerId}`}>
      <Label htmlFor={inputId} className="sr-only">
        {t('userDetail.wireguard.peers.peerRateInputAria')}
      </Label>
      <div className="flex items-center gap-1">
        <Input
          id={inputId}
          type="number"
          inputMode="numeric"
          min={0}
          max={1000000}
          step={1}
          value={draft}
          className="h-8 w-24 font-mono text-xs"
          aria-label={t('userDetail.wireguard.peers.peerRateInputAria')}
          disabled={managed || unavailable || inFlight}
          onChange={(e) => {
            setDraft(e.target.value);
            setTouched(true);
          }}
        />
        <Button
          type="button"
          size="sm"
          disabled={managed || unavailable || inFlight || invalid || !dirty}
          onClick={onSave}
        >
          {t('userDetail.wireguard.peers.save')}
        </Button>
      </div>
      {invalid
        ? (
            <p className="text-xs text-destructive" role="alert">
              {t('userDetail.wireguard.peers.peerRateInvalid')}
            </p>
          )
        : null}
    </div>
  );
}

interface WgAddDeviceDialogProps {
  open: boolean;
  onOpenChange: Dispatch<SetStateAction<boolean>> | ((open: boolean) => void);
  pending: boolean;
  onSubmit: (body: { public_key?: string; label?: string }) => void;
}

export function WgAddDeviceDialog({
  open,
  onOpenChange,
  pending,
  onSubmit,
}: WgAddDeviceDialogProps) {
  const managed = useManagedMode();
  const { t } = useTranslation();
  const [label, setLabel] = useState('');
  const [publicKey, setPublicKey] = useState('');
  const labelId = useId();
  const publicKeyId = useId();

  /* eslint-disable react/set-state-in-effect */
  useEffect(() => {
    if (!open) {
      setLabel('');
      setPublicKey('');
    }
  }, [open]);
  /* eslint-enable react/set-state-in-effect */

  const publicKeyTrimmed = publicKey.trim();
  const publicKeyInvalid
    = publicKeyTrimmed.length > 0 && !isValidBase64Wgkey(publicKeyTrimmed);

  const labelTrimmed = label.trim();
  const labelInvalid = labelTrimmed.length > 64;

  const submit = () => {
    if (publicKeyInvalid || labelInvalid)
      return;
    const body: { public_key?: string; label?: string } = {};
    if (publicKeyTrimmed)
      body.public_key = publicKeyTrimmed;
    if (labelTrimmed)
      body.label = labelTrimmed;
    onSubmit(body);
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent data-testid="wg-add-device-dialog">
        <DialogHeader>
          <DialogTitle>{t('userDetail.wireguard.peers.addDialogTitle')}</DialogTitle>
          <DialogDescription>
            {t('userDetail.wireguard.peers.addDialogDescription')}
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-3">
          <div className="grid gap-1.5">
            <Label htmlFor={labelId}>{t('userDetail.wireguard.peers.label')}</Label>
            <Input
              id={labelId}
              value={label}
              placeholder={t('userDetail.wireguard.peers.labelPlaceholder')}
              onChange={(e) => setLabel(e.target.value)}
              maxLength={128}
              aria-label={t('userDetail.wireguard.peers.labelInputAria')}
            />
            <p className="text-xs text-muted-foreground">
              {labelInvalid
                ? t('userDetail.wireguard.peers.invalidLabel')
                : t('userDetail.wireguard.peers.labelHelp')}
            </p>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor={publicKeyId}>
              {t('userDetail.wireguard.peers.publicKeyOptional')}
            </Label>
            <Input
              id={publicKeyId}
              value={publicKey}
              onChange={(e) => setPublicKey(e.target.value)}
              placeholder={t('userDetail.wireguard.peers.publicKeyPlaceholder')}
              className="font-mono"
              spellCheck={false}
              autoComplete="off"
            />
            {publicKeyInvalid
              ? (
                  <p className="text-xs text-destructive">
                    {t('userDetail.wireguard.peers.publicKeyInvalid')}
                  </p>
                )
              : null}
          </div>
        </div>
        <DialogFooter>
          <Button
            type="button"
            size="sm"
            variant="ghost"
            disabled={pending}
            onClick={() => onOpenChange(false)}
          >
            {t('userDetail.wireguard.peers.cancel')}
          </Button>
          <Button
            type="button"
            size="sm"
            disabled={managed || pending || publicKeyInvalid || labelInvalid}
            onClick={submit}
          >
            {pending
              ? t('userDetail.working')
              : t('userDetail.wireguard.peers.addDialogSubmit')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function handleAddError(
  err: ApiError,
  toaster: ReturnType<typeof useToaster>,
  t: (key: string, values?: Record<string, unknown>) => string,
) {
  if (err.status === 409 && err.code === 'wg-max-peers-exceeded') {
    const cap = readCapFromBody(err.body);
    toaster.error(
      t('userDetail.wireguard.peers.capExceededTitle'),
      cap !== null
        ? t('userDetail.wireguard.peers.capExceededWithCount', { cap })
        : t('userDetail.wireguard.peers.capExceededUnknown'),
    );
    return;
  }
  if (err.code === 'wg-invalid-label') {
    toaster.error(
      t('userDetail.wireguard.peers.invalidLabelTitle'),
      t('userDetail.wireguard.peers.invalidLabel'),
    );
    return;
  }
  toaster.error(t('userDetail.wireguard.peers.addDeviceFailed'), err.message);
}

function readCapFromBody(body: string | undefined): number | null {
  if (!body)
    return null;
  try {
    const obj = JSON.parse(body) as { cap?: unknown };
    if (typeof obj === 'object' && obj !== null && typeof obj.cap === 'number') {
      return obj.cap;
    }
  }
  catch {
    // ignore — body wasn't JSON; fall through to the generic copy.
  }
  return null;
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

// WG keys are 32 bytes => 44 base64 chars with one trailing `=`. Accept
// both standard and URL-safe alphabets so users can paste output from
// `wg pubkey` directly without trimming.
function isValidBase64Wgkey(raw: string): boolean {
  const trimmed = raw.trim();
  if (trimmed.length !== 44 || !trimmed.endsWith('='))
    return false;
  return /^[\w+/-]{43}=$/.test(trimmed);
}
