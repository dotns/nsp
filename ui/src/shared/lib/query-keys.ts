import type { IptablesSource } from '@/shared/types';

export const queryKeys = {
  status: ['status'] as const,
  me: ['me'] as const,
  users: ['users'] as const,
  user: (id: string) => ['users', id] as const,
  userSs: (id: string) => ['users', id, 'ss'] as const,
  userSsRate: (id: string) => ['users', id, 'ss', 'rate'] as const,
  userWg: (id: string) => ['users', id, 'wg'] as const,
  userWgRate: (id: string) => ['users', id, 'wg', 'rate'] as const,
  userWgPeers: (id: string) => ['users', id, 'wg', 'peers'] as const,
  userWgPeer: (id: string, peerId: string) => ['users', id, 'wg', 'peers', peerId] as const,
  userWgPeerRate: (id: string, peerId: string) =>
    ['users', id, 'wg', 'peers', peerId, 'rate'] as const,
  userWgPeerTraffic: (id: string, peerId: string, since?: number, limit?: number) =>
    ['users', id, 'wg', 'peers', peerId, 'traffic', since ?? 0, limit ?? 168] as const,
  userWgQuicProfile: (id: string, peerId: string) =>
    ['users', id, 'wg', 'peers', peerId, 'quic-profile'] as const,
  userProxy: (id: string) => ['users', id, 'proxy'] as const,
  ssStatus: ['protocol', 'ss', 'status'] as const,
  wgStatus: ['protocol', 'wg', 'status'] as const,
  wgQuicStatus: ['protocol', 'wg', 'quic', 'status'] as const,
  proxyStatus: ['protocol', 'proxy', 'status'] as const,
  settings: ['settings'] as const,
  dns: ['dns'] as const,
  splitTunnel: ['split-tunnel'] as const,
  audit: ['audit'] as const,
  iptables: (source?: IptablesSource) =>
    source ? (['iptables', source] as const) : (['iptables'] as const),
};
