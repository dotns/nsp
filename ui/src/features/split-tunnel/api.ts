import type { UseQueryOptions } from '@tanstack/react-query';
import type { ApiError } from '@/shared/lib/http';
import type {
  SplitTunnelRefreshResponse,
  SplitTunnelSettings,
  SplitTunnelStatus,
} from '@/shared/types';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiRequest } from '@/shared/lib/http';
import { queryKeys } from '@/shared/lib/query-keys';

export function useSplitTunnelStatusQuery(
  opts?: Partial<UseQueryOptions<SplitTunnelStatus, ApiError>>,
) {
  return useQuery<SplitTunnelStatus, ApiError>({
    queryKey: queryKeys.splitTunnel,
    queryFn: () => apiRequest<SplitTunnelStatus>('/api/split-tunnel/status'),
    retry: false,
    ...opts,
  });
}

export function useUpdateSplitTunnelMutation() {
  const qc = useQueryClient();
  return useMutation<SplitTunnelSettings, ApiError, SplitTunnelSettings>({
    mutationFn: (body) =>
      apiRequest<SplitTunnelSettings>('/api/split-tunnel', { method: 'PUT', body }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: queryKeys.splitTunnel });
    },
  });
}

export function useRefreshSplitTunnelMutation() {
  const qc = useQueryClient();
  return useMutation<SplitTunnelRefreshResponse, ApiError, void>({
    mutationFn: () =>
      apiRequest<SplitTunnelRefreshResponse>('/api/split-tunnel/refresh', { method: 'POST' }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: queryKeys.splitTunnel });
    },
  });
}
