// Per-peer QUIC obfuscation sub-panel rendered under each WG peer row.
// Owns enable / disable / rotate, the one-shot PSK reveal sheet, the
// profile JSON + QR PNG export, and the companion-binary link. The PSK
// stays in ephemeral component state — never in TanStack Query cache —
// and is dropped as soon as the reveal sheet closes.
//
// The server-rendered `wg_quick` carries the literal
// `<client-private-key>` placeholder because the API never sees the
// peer's private half. Before any profile leaves the browser the SPA
// prompts for that private key and substitutes it locally.

import type { SecretBlock } from '@/features/users/components/secret-reveal';
import type { UserWgPeerTunnelEnabled, WgPeer, WgQuicProfile } from '@/shared/types';
import { useQueryClient } from '@tanstack/react-query';
import { Download, Globe, KeyRound, QrCode, RefreshCw, ShieldOff } from 'lucide-react';
import QRCode from 'qrcode';
import { useEffect, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useManagedMode } from '@/features/managed/managed-mode';
import {
  useDisableUserWgPeerTunnelMutation,
  useUserWgPeerProfileQuery,
} from '@/features/users/api';
import { SecretReveal } from '@/features/users/components/secret-reveal';
import { Badge } from '@/shared/components/ui/badge';
import { Button } from '@/shared/components/ui/button';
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
import { useToaster } from '@/shared/components/ui/toast';
import { apiRequest } from '@/shared/lib/http';
import { queryKeys } from '@/shared/lib/query-keys';

const CLIENT_PRIVATE_KEY_PLACEHOLDER = '<client-private-key>';

interface QuicTunnelSectionProps {
  userId: string;
  peer: WgPeer;
  unavailable: boolean;
}

export function QuicTunnelSection({ userId, peer, unavailable }: QuicTunnelSectionProps) {
  const managed = useManagedMode();
  const { t } = useTranslation();
  const toaster = useToaster();
  const qc = useQueryClient();
  const tunnelEnabled = peer.tunnel_enabled ?? false;

  const disableMut = useDisableUserWgPeerTunnelMutation();
  const profileQuery = useUserWgPeerProfileQuery(userId, peer.id, { enabled: tunnelEnabled });

  // `revealMaterial` is the only place the plaintext PSK lives. Closing
  // the reveal sheet drops the reference (see `closeReveal`); we never
  // route it through TanStack Query.
  const [revealMaterial, setRevealMaterial] = useState<UserWgPeerTunnelEnabled | null>(null);
  const [revealKind, setRevealKind] = useState<'enabled' | 'rotated'>('enabled');
  const [pkPromptAction, setPkPromptAction] = useState<PrivateKeyPromptAction | null>(null);
  const [enableInflight, setEnableInflight] = useState(false);
  const [rotateInflight, setRotateInflight] = useState(false);

  const closeReveal = () => {
    setRevealMaterial(null);
  };

  const invalidateTunnelQueries = () => {
    qc.invalidateQueries({ queryKey: queryKeys.userWgPeers(userId) });
    qc.invalidateQueries({ queryKey: queryKeys.userWgPeer(userId, peer.id) });
    qc.invalidateQueries({ queryKey: queryKeys.userWgQuicProfile(userId, peer.id) });
  };

  const handleEnable = async () => {
    setEnableInflight(true);
    try {
      const material = await apiRequest<UserWgPeerTunnelEnabled>(
        `/api/users/${encodeURIComponent(userId)}/wg/peers/${encodeURIComponent(peer.id)}/tunnel`,
        { method: 'POST' },
      );
      setRevealKind('enabled');
      setRevealMaterial(material);
      invalidateTunnelQueries();
    }
    catch (e) {
      toaster.error(t('userDetail.wireguard.peers.tunnel.enableFailed'), errorMessage(e));
    }
    finally {
      setEnableInflight(false);
    }
  };

  const handleDisable = () => {
    if (!window.confirm(t('userDetail.wireguard.peers.tunnel.confirmDisable')))
      return;
    disableMut.mutate(
      { id: userId, peerId: peer.id },
      {
        onSuccess: () =>
          toaster.success(t('userDetail.wireguard.peers.tunnel.disabledSuccess')),
        onError: (e) =>
          toaster.error(t('userDetail.wireguard.peers.tunnel.disableFailed'), e.message),
      },
    );
  };

  const handleRotate = async () => {
    if (!window.confirm(t('userDetail.wireguard.peers.tunnel.confirmRotate')))
      return;
    setRotateInflight(true);
    try {
      const material = await apiRequest<UserWgPeerTunnelEnabled>(
        `/api/users/${encodeURIComponent(userId)}/wg/peers/${encodeURIComponent(peer.id)}/tunnel/rotate`,
        { method: 'POST' },
      );
      setRevealKind('rotated');
      setRevealMaterial(material);
      invalidateTunnelQueries();
    }
    catch (e) {
      toaster.error(t('userDetail.wireguard.peers.tunnel.rotateFailed'), errorMessage(e));
    }
    finally {
      setRotateInflight(false);
    }
  };

  const peerLabel = peer.label && peer.label.trim() !== ''
    ? peer.label
    : peer.public_key.slice(0, 8);

  const handleProfileDownload = () => {
    if (!profileQuery.data)
      return;
    setPkPromptAction('download');
  };

  const [qrPreview, setQrPreview] = useState<string | null>(null);
  const handleQrPreview = () => {
    if (!profileQuery.data)
      return;
    setPkPromptAction('qr');
  };

  const handlePrivateKeySubmit = async (priv: string) => {
    const profile = profileQuery.data;
    const action = pkPromptAction;
    setPkPromptAction(null);
    if (!profile || !action)
      return;
    const merged: WgQuicProfile = {
      ...profile,
      wg_quick: profile.wg_quick.split(CLIENT_PRIVATE_KEY_PLACEHOLDER).join(priv),
    };
    const psk = revealMaterial?.psk ?? null;
    const payload: WgQuicProfile & { psk?: string } = psk ? { ...merged, psk } : merged;
    if (action === 'download') {
      triggerDownload(
        new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' }),
        `nsp-quic-tun-${sanitizeSlug(peerLabel)}.json`,
      );
      toaster.success(t('userDetail.wireguard.peers.tunnel.downloadSuccess'));
      return;
    }
    if (action === 'qr') {
      try {
        const dataUrl = await QRCode.toDataURL(JSON.stringify(payload), {
          errorCorrectionLevel: 'M',
          margin: 1,
          width: 320,
        });
        setQrPreview(dataUrl);
      }
      catch (err) {
        toaster.error(
          t('userDetail.wireguard.peers.tunnel.qrFailed'),
          err instanceof Error ? err.message : String(err),
        );
      }
    }
  };

  const revealBlocks: SecretBlock[] = revealMaterial
    ? [
        {
          label: t('userDetail.wireguard.peers.tunnel.pskLabel'),
          value: revealMaterial.psk,
          filename: `nsp-quic-tun-${sanitizeSlug(peerLabel)}.psk.txt`,
        },
      ]
    : [];

  const profile = profileQuery.data;
  const mutationPending
    = enableInflight || disableMut.isPending || rotateInflight;

  return (
    <div
      data-testid={`quic-tunnel-section-${peer.id}`}
      className="rounded-md border border-border/60 bg-muted/30 p-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-sm font-medium">
          <Globe className="h-4 w-4" />
          {t('userDetail.wireguard.peers.tunnel.title')}
          {tunnelEnabled
            ? <Badge variant="success">{t('userDetail.wireguard.peers.tunnel.enabled')}</Badge>
            : <Badge variant="muted">{t('userDetail.wireguard.peers.tunnel.disabled')}</Badge>}
        </div>
        <div className="flex items-center gap-2">
          {tunnelEnabled
            ? (
                <>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={managed || unavailable || mutationPending}
                    onClick={handleRotate}
                  >
                    <RefreshCw
                      className={`mr-1 h-3.5 w-3.5 ${rotateInflight ? 'animate-spin' : ''}`}
                    />
                    {t('userDetail.wireguard.peers.tunnel.rotate')}
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="destructive"
                    disabled={managed || unavailable || mutationPending}
                    onClick={handleDisable}
                    aria-label={t('userDetail.wireguard.peers.tunnel.disable')}
                  >
                    <ShieldOff className="mr-1 h-3.5 w-3.5" />
                    {t('userDetail.wireguard.peers.tunnel.disable')}
                  </Button>
                </>
              )
            : null}
          <Switch
            checked={tunnelEnabled}
            disabled={managed || unavailable || mutationPending}
            onCheckedChange={(next) => {
              if (next && !tunnelEnabled)
                handleEnable();
              else if (!next && tunnelEnabled)
                handleDisable();
            }}
            aria-label={t('userDetail.wireguard.peers.tunnel.toggleAria', {
              label: peerLabel,
            })}
          />
        </div>
      </div>

      {tunnelEnabled
        ? (
            <QuicTunnelDetails
              profile={profile}
              loading={profileQuery.isLoading}
              error={profileQuery.isError}
              onDownloadProfile={handleProfileDownload}
              onShowQr={handleQrPreview}
              downloadDisabled={unavailable || profileQuery.isLoading || !profile}
            />
          )
        : null}

      <SecretReveal
        open={revealMaterial !== null}
        onClose={closeReveal}
        title={
          revealKind === 'rotated'
            ? t('userDetail.wireguard.peers.tunnel.pskRevealRotatedTitle', { label: peerLabel })
            : t('userDetail.wireguard.peers.tunnel.pskRevealTitle', { label: peerLabel })
        }
        description={t('userDetail.wireguard.peers.tunnel.pskRevealDescription')}
        blocks={revealBlocks}
      />

      <PrivateKeyPromptDialog
        open={pkPromptAction !== null}
        onSubmit={handlePrivateKeySubmit}
        onCancel={() => setPkPromptAction(null)}
      />

      <QrPreviewDialog
        url={qrPreview}
        onClose={() => setQrPreview(null)}
        downloadName={`nsp-quic-tun-${sanitizeSlug(peerLabel)}.png`}
      />
    </div>
  );
}

interface QuicTunnelDetailsProps {
  profile: WgQuicProfile | undefined;
  loading: boolean;
  error: boolean;
  onDownloadProfile: () => void;
  onShowQr: () => void;
  downloadDisabled: boolean;
}

function QuicTunnelDetails({
  profile,
  loading,
  error,
  onDownloadProfile,
  onShowQr,
  downloadDisabled,
}: QuicTunnelDetailsProps) {
  const { t } = useTranslation();
  const toaster = useToaster();

  if (loading) {
    return (
      <p className="mt-2 text-xs text-muted-foreground">
        {t('userDetail.wireguard.peers.tunnel.loadingProfile')}
      </p>
    );
  }
  if (error || !profile) {
    return (
      <p className="mt-2 text-xs text-destructive" role="alert">
        {t('userDetail.wireguard.peers.tunnel.profileUnavailable')}
      </p>
    );
  }

  const pinDisplay = profile.pin
    ? `sha256:${profile.pin}`
    : t('userDetail.wireguard.peers.tunnel.pinAcme');

  return (
    <div className="mt-3 grid gap-2 text-xs">
      <dl className="grid gap-1 sm:grid-cols-[max-content_1fr]">
        <dt className="text-muted-foreground">
          {t('userDetail.wireguard.peers.tunnel.endpoint')}
        </dt>
        <dd className="break-all font-mono">{profile.endpoint}</dd>
        <dt className="text-muted-foreground">
          {t('userDetail.wireguard.peers.tunnel.pin')}
        </dt>
        <dd className="break-all font-mono" data-testid="quic-tunnel-pin">
          {pinDisplay}
        </dd>
        <dt className="text-muted-foreground">
          {t('userDetail.wireguard.peers.tunnel.modeLabel')}
        </dt>
        <dd className="font-mono">{profile.mode}</dd>
      </dl>
      <div className="flex flex-wrap items-center gap-2 pt-1">
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={downloadDisabled}
          onClick={onDownloadProfile}
        >
          <Download className="mr-1 h-3.5 w-3.5" />
          {t('userDetail.wireguard.peers.tunnel.downloadProfile')}
        </Button>
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={downloadDisabled}
          onClick={onShowQr}
        >
          <QrCode className="mr-1 h-3.5 w-3.5" />
          {t('userDetail.wireguard.peers.tunnel.downloadQr')}
        </Button>
        <Button
          type="button"
          size="sm"
          variant="ghost"
          disabled
          title={t('userDetail.wireguard.peers.tunnel.companionPending')}
          onClick={() =>
            toaster.error(t('userDetail.wireguard.peers.tunnel.companionPending'))}
        >
          <KeyRound className="mr-1 h-3.5 w-3.5" />
          {t('userDetail.wireguard.peers.tunnel.downloadCompanion')}
        </Button>
      </div>
    </div>
  );
}

type PrivateKeyPromptAction = 'download' | 'qr';

interface PrivateKeyPromptDialogProps {
  open: boolean;
  onSubmit: (priv: string) => void;
  onCancel: () => void;
}

function PrivateKeyPromptDialog({ open, onSubmit, onCancel }: PrivateKeyPromptDialogProps) {
  const managed = useManagedMode();
  const { t } = useTranslation();
  const [draft, setDraft] = useState('');
  const inputId = useId();

  /* eslint-disable react/set-state-in-effect */
  useEffect(() => {
    if (!open)
      setDraft('');
  }, [open]);
  /* eslint-enable react/set-state-in-effect */

  const trimmed = draft.trim();
  const invalid = trimmed.length > 0 && !isValidWgPrivateKey(trimmed);

  const submitDraft = () => {
    if (invalid || trimmed.length === 0)
      return;
    onSubmit(trimmed);
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (!o)
          onCancel();
      }}
    >
      <DialogContent data-testid="quic-tunnel-pk-prompt">
        <DialogHeader>
          <DialogTitle>
            {t('userDetail.wireguard.peers.tunnel.clientPrivateKeyPromptTitle')}
          </DialogTitle>
          <DialogDescription>
            {t('userDetail.wireguard.peers.tunnel.clientPrivateKeyPromptDescription')}
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-1.5">
          <Label htmlFor={inputId}>
            {t('userDetail.wireguard.peers.tunnel.clientPrivateKeyLabel')}
          </Label>
          <Input
            id={inputId}
            value={draft}
            spellCheck={false}
            autoComplete="off"
            className="font-mono"
            onChange={(e) => setDraft(e.target.value)}
            aria-label={t('userDetail.wireguard.peers.tunnel.clientPrivateKeyLabel')}
          />
          {invalid
            ? (
                <p className="text-xs text-destructive" role="alert">
                  {t('userDetail.wireguard.peers.tunnel.clientPrivateKeyInvalid')}
                </p>
              )
            : null}
        </div>
        <DialogFooter>
          <Button
            type="button"
            size="sm"
            variant="ghost"
            onClick={onCancel}
          >
            {t('userDetail.wireguard.peers.tunnel.cancel')}
          </Button>
          <Button
            type="button"
            size="sm"
            disabled={managed || invalid || trimmed.length === 0}
            onClick={submitDraft}
          >
            {t('userDetail.wireguard.peers.tunnel.substitute')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

interface QrPreviewDialogProps {
  url: string | null;
  onClose: () => void;
  downloadName: string;
}

function QrPreviewDialog({ url, onClose, downloadName }: QrPreviewDialogProps) {
  const { t } = useTranslation();
  const open = url !== null;
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (!o)
          onClose();
      }}
    >
      <DialogContent data-testid="quic-tunnel-qr-preview" className="max-w-md">
        <DialogHeader>
          <DialogTitle>{t('userDetail.wireguard.peers.tunnel.qrPreviewTitle')}</DialogTitle>
          <DialogDescription>
            {t('userDetail.wireguard.peers.tunnel.qrPreviewDescription')}
          </DialogDescription>
        </DialogHeader>
        {url
          ? (
              <div className="grid place-items-center gap-3 py-2">
                <img
                  src={url}
                  alt={t('userDetail.wireguard.peers.tunnel.qrAlt')}
                  className="h-64 w-64 rounded-md border border-border bg-white p-2"
                  data-testid="quic-tunnel-qr-img"
                />
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    fetch(url)
                      .then((r) => r.blob())
                      .then((blob) => triggerDownload(blob, downloadName));
                  }}
                >
                  <Download className="mr-1 h-3.5 w-3.5" />
                  {t('userDetail.wireguard.peers.tunnel.downloadQrPng')}
                </Button>
              </div>
            )
          : null}
        <DialogFooter>
          <Button type="button" size="sm" variant="secondary" onClick={onClose}>
            {t('userDetail.wireguard.peers.tunnel.close')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function triggerDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function sanitizeSlug(input: string): string {
  const trimmed = input.trim();
  if (!trimmed)
    return 'peer';
  return trimmed.replace(/[^\w-]+/g, '-').replace(/^-+|-+$/g, '') || 'peer';
}

// WireGuard private keys are base64-encoded 32-byte values: 44 chars
// with one trailing `=` using wg-quick's standard base64 alphabet.
export function isValidWgPrivateKey(raw: string): boolean {
  const trimmed = raw.trim();
  if (!/^[a-z0-9+/]{43}=$/i.test(trimmed))
    return false;
  try {
    return atob(trimmed).length === 32;
  }
  catch {
    return false;
  }
}

function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
