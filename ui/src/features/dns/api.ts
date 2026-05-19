import type { UseQueryOptions } from '@tanstack/react-query';
import type { ApiError } from '@/shared/lib/http';
import type { DnsConfig } from '@/shared/types';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiRequest } from '@/shared/lib/http';
import { queryKeys } from '@/shared/lib/query-keys';

export function useDnsQuery(opts?: Partial<UseQueryOptions<DnsConfig, ApiError>>) {
  return useQuery<DnsConfig, ApiError>({
    queryKey: queryKeys.dns,
    queryFn: () => apiRequest<DnsConfig>('/api/dns'),
    retry: false,
    ...opts,
  });
}

export function useUpdateDnsMutation() {
  const qc = useQueryClient();
  return useMutation<DnsConfig, ApiError, DnsConfig>({
    mutationFn: (body) => apiRequest<DnsConfig>('/api/dns', { method: 'PUT', body }),
    onSuccess: (data) => {
      // The server echoes the persisted (normalised) shape; seed the
      // cache directly so the form re-renders against what a future
      // restart will see, then invalidate to pick up any side-effects
      // (e.g. the WG IPAM secondary reservation flipping state).
      qc.setQueryData(queryKeys.dns, data);
      qc.invalidateQueries({ queryKey: queryKeys.dns });
      qc.invalidateQueries({ queryKey: queryKeys.wgStatus });
    },
  });
}
