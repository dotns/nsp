// Top-level health (`useStatusQuery`) plus protocol service lifecycle (status,
// start, stop) for both Shadowsocks and WireGuard. Per-user SS / WG
// hooks live in `features/users/api.ts`.

import type { UseQueryOptions } from '@tanstack/react-query';
import type { ApiError } from '@/shared/lib/http';
import type {
  ProxyStatus,
  SsStatus,
  StatusResponse,
  WgQuicStatus,
  WgStatus,
} from '@/shared/types';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiRequest } from '@/shared/lib/http';
import { queryKeys } from '@/shared/lib/query-keys';

export function useStatusQuery(opts?: Partial<UseQueryOptions<StatusResponse, ApiError>>) {
  return useQuery<StatusResponse, ApiError>({
    queryKey: queryKeys.status,
    queryFn: () => apiRequest<StatusResponse>('/api/status'),
    refetchInterval: 30_000,
    ...opts,
  });
}

export function useSsStatusQuery(opts?: Partial<UseQueryOptions<SsStatus, ApiError>>) {
  return useQuery<SsStatus, ApiError>({
    queryKey: queryKeys.ssStatus,
    queryFn: () => apiRequest<SsStatus>('/api/protocol/ss/status'),
    refetchInterval: 15_000,
    ...opts,
  });
}

export function useSsStartMutation() {
  const qc = useQueryClient();
  return useMutation<void, ApiError, void>({
    mutationFn: () => apiRequest<void>('/api/protocol/ss/start', { method: 'POST' }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: queryKeys.ssStatus });
      qc.invalidateQueries({ queryKey: queryKeys.status });
    },
  });
}

export function useSsStopMutation() {
  const qc = useQueryClient();
  return useMutation<void, ApiError, void>({
    mutationFn: () => apiRequest<void>('/api/protocol/ss/stop', { method: 'POST' }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: queryKeys.ssStatus });
      qc.invalidateQueries({ queryKey: queryKeys.status });
    },
  });
}

export function useWgStatusQuery(opts?: Partial<UseQueryOptions<WgStatus, ApiError>>) {
  return useQuery<WgStatus, ApiError>({
    queryKey: queryKeys.wgStatus,
    queryFn: () => apiRequest<WgStatus>('/api/protocol/wg/status'),
    refetchInterval: 15_000,
    ...opts,
  });
}

// QUIC obfuscation gateway status. Read-only widget on the services
// page; polls at 30s — the gateway state changes slowly (cert rotation,
// mode downgrade) and a tighter loop would burn API cycles without
// surfacing new information.
export function useWgQuicStatusQuery(opts?: Partial<UseQueryOptions<WgQuicStatus, ApiError>>) {
  return useQuery<WgQuicStatus, ApiError>({
    queryKey: queryKeys.wgQuicStatus,
    queryFn: () => apiRequest<WgQuicStatus>('/api/wg/quic/status'),
    refetchInterval: 30_000,
    ...opts,
  });
}

export function useWgStartMutation() {
  const qc = useQueryClient();
  return useMutation<void, ApiError, void>({
    mutationFn: () => apiRequest<void>('/api/protocol/wg/start', { method: 'POST' }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: queryKeys.wgStatus });
      qc.invalidateQueries({ queryKey: queryKeys.status });
    },
  });
}

export function useWgStopMutation() {
  const qc = useQueryClient();
  return useMutation<void, ApiError, void>({
    mutationFn: () => apiRequest<void>('/api/protocol/wg/stop', { method: 'POST' }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: queryKeys.wgStatus });
      qc.invalidateQueries({ queryKey: queryKeys.status });
    },
  });
}

export function useProxyStatusQuery(opts?: Partial<UseQueryOptions<ProxyStatus, ApiError>>) {
  return useQuery<ProxyStatus, ApiError>({
    queryKey: queryKeys.proxyStatus,
    queryFn: () => apiRequest<ProxyStatus>('/api/protocol/proxy/status'),
    refetchInterval: 15_000,
    ...opts,
  });
}

export function useProxyStartMutation() {
  const qc = useQueryClient();
  return useMutation<void, ApiError, void>({
    mutationFn: () => apiRequest<void>('/api/protocol/proxy/start', { method: 'POST' }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: queryKeys.proxyStatus });
      qc.invalidateQueries({ queryKey: queryKeys.status });
    },
  });
}

export function useProxyStopMutation() {
  const qc = useQueryClient();
  return useMutation<void, ApiError, void>({
    mutationFn: () => apiRequest<void>('/api/protocol/proxy/stop', { method: 'POST' }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: queryKeys.proxyStatus });
      qc.invalidateQueries({ queryKey: queryKeys.status });
    },
  });
}
