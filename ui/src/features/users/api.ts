// All user-scoped reads/writes (including per-user SS/WG detail + rotate)
// live here. See api.architecture.test.ts for the regression guard against
// resurrecting the old per-protocol endpoints.

import type { UseQueryOptions } from '@tanstack/react-query';
import type { ApiError } from '@/shared/lib/http';
import type {
  SsPortPreflightRequest,
  SsPortPreflightResponse,
  SsUserPortRequest,
  UserCreateRequest,
  UserEntry,
  UserProtocolAck,
  UserProxyDetail,
  UserProxyEnabled,
  UserSsDetail,
  UserSsEnabled,
  UserUpdateRequest,
  UserWgEnabled,
  UserWgEnableRequest,
  UserWgPeerCreate,
  WgPeer,
  WgPeerTraffic,
  WgQuicProfile,
} from '@/shared/types';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiRequest } from '@/shared/lib/http';
import { queryKeys } from '@/shared/lib/query-keys';

export function useUsersQuery(opts?: Partial<UseQueryOptions<UserEntry[], ApiError>>) {
  return useQuery<UserEntry[], ApiError>({
    queryKey: queryKeys.users,
    queryFn: () => apiRequest<UserEntry[]>('/api/users'),
    ...opts,
  });
}

export function useUserQuery(id: string, opts?: Partial<UseQueryOptions<UserEntry, ApiError>>) {
  return useQuery<UserEntry, ApiError>({
    queryKey: queryKeys.user(id),
    queryFn: () => apiRequest<UserEntry>(`/api/users/${encodeURIComponent(id)}`),
    enabled: !!id,
    ...opts,
  });
}

export function useCreateUserMutation() {
  const qc = useQueryClient();
  return useMutation<UserEntry, ApiError, UserCreateRequest>({
    mutationFn: (body) => apiRequest<UserEntry>('/api/users', { method: 'POST', body }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: queryKeys.users });
    },
  });
}

export function useUpdateUserMutation() {
  const qc = useQueryClient();
  return useMutation<UserEntry, ApiError, { id: string; body: UserUpdateRequest }>({
    mutationFn: ({ id, body }) =>
      apiRequest<UserEntry>(`/api/users/${encodeURIComponent(id)}`, { method: 'PATCH', body }),
    onSuccess: (data) => {
      qc.invalidateQueries({ queryKey: queryKeys.users });
      qc.invalidateQueries({ queryKey: queryKeys.user(data.id) });
    },
  });
}

export function useDeleteUserMutation() {
  const qc = useQueryClient();
  return useMutation<void, ApiError, string>({
    mutationFn: (id) =>
      apiRequest<void>(`/api/users/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: (_data, id) => {
      qc.invalidateQueries({ queryKey: queryKeys.users });
      qc.invalidateQueries({ queryKey: queryKeys.user(id) });
      qc.invalidateQueries({ queryKey: queryKeys.ssStatus });
      qc.invalidateQueries({ queryKey: queryKeys.wgStatus });
      qc.invalidateQueries({ queryKey: queryKeys.status });
    },
  });
}

// ---- per-user SS ----

export function useUserSsDetailQuery(
  id: string,
  opts?: Partial<UseQueryOptions<UserSsDetail, ApiError>>,
) {
  return useQuery<UserSsDetail, ApiError>({
    queryKey: queryKeys.userSs(id),
    queryFn: () => apiRequest<UserSsDetail>(`/api/users/${encodeURIComponent(id)}/ss`),
    enabled: !!id,
    ...opts,
  });
}

export function useEnableUserSsMutation() {
  const qc = useQueryClient();
  return useMutation<UserSsEnabled, ApiError, string>({
    mutationFn: (id) =>
      apiRequest<UserSsEnabled>(`/api/users/${encodeURIComponent(id)}/ss`, { method: 'POST' }),
    onSuccess: (_data, id) => {
      qc.invalidateQueries({ queryKey: queryKeys.users });
      qc.invalidateQueries({ queryKey: queryKeys.user(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userSs(id) });
      qc.invalidateQueries({ queryKey: queryKeys.ssStatus });
      qc.invalidateQueries({ queryKey: queryKeys.status });
    },
  });
}

export function useDisableUserSsMutation() {
  const qc = useQueryClient();
  return useMutation<UserProtocolAck, ApiError, string>({
    mutationFn: (id) =>
      apiRequest<UserProtocolAck>(`/api/users/${encodeURIComponent(id)}/ss`, {
        method: 'DELETE',
      }),
    onSuccess: (_data, id) => {
      qc.invalidateQueries({ queryKey: queryKeys.users });
      qc.invalidateQueries({ queryKey: queryKeys.user(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userSs(id) });
      qc.invalidateQueries({ queryKey: queryKeys.ssStatus });
      qc.invalidateQueries({ queryKey: queryKeys.status });
    },
  });
}

export function useRotateUserSsMutation() {
  const qc = useQueryClient();
  return useMutation<UserSsEnabled, ApiError, string>({
    mutationFn: (id) =>
      apiRequest<UserSsEnabled>(`/api/users/${encodeURIComponent(id)}/ss/rotate`, {
        method: 'POST',
      }),
    onSuccess: (_data, id) => {
      qc.invalidateQueries({ queryKey: queryKeys.userSs(id) });
    },
  });
}

// SS-001 P7: per-user port override + preflight.
//
// PUT /api/users/{id}/ss/port persists (or clears) the override and
// triggers a reconciler tick so the live listener slots converge. The
// preflight POST is a side-effect-free probe used to validate the
// chosen port before Save lights up.
export function useUpdateUserSsPortMutation() {
  const qc = useQueryClient();
  return useMutation<void, ApiError, { id: string; body: SsUserPortRequest }>({
    mutationFn: ({ id, body }) =>
      apiRequest<void>(`/api/users/${encodeURIComponent(id)}/ss/port`, {
        method: 'PUT',
        body,
      }),
    onSuccess: (_data, { id }) => {
      qc.invalidateQueries({ queryKey: queryKeys.users });
      qc.invalidateQueries({ queryKey: queryKeys.user(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userSs(id) });
      qc.invalidateQueries({ queryKey: queryKeys.ssStatus });
      qc.invalidateQueries({ queryKey: queryKeys.status });
    },
  });
}

export function useSsPortPreflightMutation() {
  return useMutation<
    SsPortPreflightResponse,
    ApiError,
    { id: string; body: SsPortPreflightRequest }
  >({
    mutationFn: ({ id, body }) =>
      apiRequest<SsPortPreflightResponse>(
        `/api/ss/users/${encodeURIComponent(id)}/port-preflight`,
        { method: 'POST', body },
      ),
  });
}

// SS-002 P7: per-user rate. The server stores rate_kbps on the SS row
// (0 = unlimited); changes here re-key the live shaper slot via the same
// reconciler poke that drives port changes.
export function useUserSsRateQuery(
  id: string,
  opts?: Partial<UseQueryOptions<{ kbps: number }, ApiError>>,
) {
  return useQuery<{ kbps: number }, ApiError>({
    queryKey: queryKeys.userSsRate(id),
    queryFn: () => apiRequest<{ kbps: number }>(`/api/users/${encodeURIComponent(id)}/ss/rate`),
    enabled: !!id,
    ...opts,
  });
}

export function useUpdateUserSsRateMutation() {
  const qc = useQueryClient();
  return useMutation<void, ApiError, { id: string; kbps: number }>({
    mutationFn: ({ id, kbps }) =>
      apiRequest<void>(`/api/users/${encodeURIComponent(id)}/ss/rate`, {
        method: 'PUT',
        body: { kbps },
      }),
    onSuccess: (_data, { id }) => {
      qc.invalidateQueries({ queryKey: queryKeys.users });
      qc.invalidateQueries({ queryKey: queryKeys.user(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userSs(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userSsRate(id) });
      qc.invalidateQueries({ queryKey: queryKeys.ssStatus });
      qc.invalidateQueries({ queryKey: queryKeys.status });
    },
  });
}

// ---- per-user WG ----

export function useUserWgDetailQuery(id: string, opts?: Partial<UseQueryOptions<WgPeer, ApiError>>) {
  return useQuery<WgPeer, ApiError>({
    queryKey: queryKeys.userWg(id),
    queryFn: () => apiRequest<WgPeer>(`/api/users/${encodeURIComponent(id)}/wg`),
    enabled: !!id,
    ...opts,
  });
}

export function useEnableUserWgMutation() {
  const qc = useQueryClient();
  return useMutation<UserWgEnabled, ApiError, { id: string; body?: UserWgEnableRequest }>({
    mutationFn: ({ id, body }) =>
      apiRequest<UserWgEnabled>(`/api/users/${encodeURIComponent(id)}/wg`, {
        method: 'POST',
        body: body ?? {},
      }),
    onSuccess: (_data, { id }) => {
      qc.invalidateQueries({ queryKey: queryKeys.users });
      qc.invalidateQueries({ queryKey: queryKeys.user(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userWg(id) });
      qc.invalidateQueries({ queryKey: queryKeys.wgStatus });
      qc.invalidateQueries({ queryKey: queryKeys.status });
    },
  });
}

export function useDisableUserWgMutation() {
  const qc = useQueryClient();
  return useMutation<UserProtocolAck, ApiError, string>({
    mutationFn: (id) =>
      apiRequest<UserProtocolAck>(`/api/users/${encodeURIComponent(id)}/wg`, {
        method: 'DELETE',
      }),
    onSuccess: (_data, id) => {
      qc.invalidateQueries({ queryKey: queryKeys.users });
      qc.invalidateQueries({ queryKey: queryKeys.user(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userWg(id) });
      qc.invalidateQueries({ queryKey: queryKeys.wgStatus });
      qc.invalidateQueries({ queryKey: queryKeys.status });
    },
  });
}

export function useRotateUserWgMutation() {
  const qc = useQueryClient();
  return useMutation<UserWgEnabled, ApiError, { id: string; body?: UserWgEnableRequest }>({
    mutationFn: ({ id, body }) =>
      apiRequest<UserWgEnabled>(`/api/users/${encodeURIComponent(id)}/wg/rotate`, {
        method: 'POST',
        body: body ?? {},
      }),
    onSuccess: (_data, { id }) => {
      qc.invalidateQueries({ queryKey: queryKeys.userWg(id) });
    },
  });
}

// WG-001 P8: per-user WG rate. The server stores rate_kbps on the WG peer
// row (0 = unlimited); changes here re-key the live tc class via the same
// reconciler poke that drives peer updates.
export function useUserWgRateQuery(
  id: string,
  opts?: Partial<UseQueryOptions<{ kbps: number }, ApiError>>,
) {
  return useQuery<{ kbps: number }, ApiError>({
    queryKey: queryKeys.userWgRate(id),
    queryFn: () => apiRequest<{ kbps: number }>(`/api/users/${encodeURIComponent(id)}/wg/rate`),
    enabled: !!id,
    ...opts,
  });
}

export function useUpdateUserWgRateMutation() {
  const qc = useQueryClient();
  return useMutation<void, ApiError, { id: string; kbps: number }>({
    mutationFn: ({ id, kbps }) =>
      apiRequest<void>(`/api/users/${encodeURIComponent(id)}/wg/rate`, {
        method: 'PUT',
        body: { kbps },
      }),
    onSuccess: (_data, { id }) => {
      qc.invalidateQueries({ queryKey: queryKeys.users });
      qc.invalidateQueries({ queryKey: queryKeys.user(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userWg(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userWgRate(id) });
      qc.invalidateQueries({ queryKey: queryKeys.wgStatus });
      qc.invalidateQueries({ queryKey: queryKeys.status });
    },
  });
}

// ---- per-user WG peer collection (WG-002 S3) ----
//
// The peer-collection routes (`POST /api/users/:id/wg/peers`,
// `DELETE …/peers/:peerId`, etc.) are the admin surface for users
// that own more than one device. The legacy single-peer hooks above
// still work for first-peer summaries; for adding/rotating/deleting
// peers the admin SPA goes through these.

export function useUserWgPeersQuery(
  id: string,
  opts?: Partial<UseQueryOptions<WgPeer[], ApiError>>,
) {
  return useQuery<WgPeer[], ApiError>({
    queryKey: queryKeys.userWgPeers(id),
    queryFn: () => apiRequest<WgPeer[]>(`/api/users/${encodeURIComponent(id)}/wg/peers`),
    enabled: !!id,
    ...opts,
  });
}

export function useUserWgPeerDetailQuery(
  id: string,
  peerId: string,
  opts?: Partial<UseQueryOptions<WgPeer, ApiError>>,
) {
  return useQuery<WgPeer, ApiError>({
    queryKey: queryKeys.userWgPeer(id, peerId),
    queryFn: () =>
      apiRequest<WgPeer>(
        `/api/users/${encodeURIComponent(id)}/wg/peers/${encodeURIComponent(peerId)}`,
      ),
    enabled: !!id && !!peerId,
    ...opts,
  });
}

export function useAddUserWgPeerMutation() {
  const qc = useQueryClient();
  return useMutation<UserWgEnabled, ApiError, { id: string; body?: UserWgPeerCreate }>({
    mutationFn: ({ id, body }) =>
      apiRequest<UserWgEnabled>(`/api/users/${encodeURIComponent(id)}/wg/peers`, {
        method: 'POST',
        body: body ?? {},
      }),
    onSuccess: (_data, { id }) => {
      qc.invalidateQueries({ queryKey: queryKeys.users });
      qc.invalidateQueries({ queryKey: queryKeys.user(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userWg(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userWgPeers(id) });
      qc.invalidateQueries({ queryKey: queryKeys.wgStatus });
      qc.invalidateQueries({ queryKey: queryKeys.status });
    },
  });
}

export function useDeleteUserWgPeerMutation() {
  const qc = useQueryClient();
  return useMutation<void, ApiError, { id: string; peerId: string }>({
    mutationFn: ({ id, peerId }) =>
      apiRequest<void>(
        `/api/users/${encodeURIComponent(id)}/wg/peers/${encodeURIComponent(peerId)}`,
        { method: 'DELETE' },
      ),
    onSuccess: (_data, { id, peerId }) => {
      qc.invalidateQueries({ queryKey: queryKeys.users });
      qc.invalidateQueries({ queryKey: queryKeys.user(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userWg(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userWgPeers(id) });
      qc.removeQueries({ queryKey: queryKeys.userWgPeer(id, peerId) });
      qc.removeQueries({ queryKey: queryKeys.userWgPeerRate(id, peerId) });
      qc.invalidateQueries({ queryKey: queryKeys.wgStatus });
      qc.invalidateQueries({ queryKey: queryKeys.status });
    },
  });
}

export function useRotateUserWgPeerMutation() {
  const qc = useQueryClient();
  return useMutation<
    UserWgEnabled,
    ApiError,
    { id: string; peerId: string; body?: UserWgPeerCreate }
  >({
    mutationFn: ({ id, peerId, body }) =>
      apiRequest<UserWgEnabled>(
        `/api/users/${encodeURIComponent(id)}/wg/peers/${encodeURIComponent(peerId)}/rotate`,
        { method: 'POST', body: body ?? {} },
      ),
    onSuccess: (_data, { id, peerId }) => {
      qc.invalidateQueries({ queryKey: queryKeys.userWg(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userWgPeers(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userWgPeer(id, peerId) });
    },
  });
}

export function useUpdateUserWgPeerLabelMutation() {
  const qc = useQueryClient();
  return useMutation<void, ApiError, { id: string; peerId: string; label: string | null }>({
    mutationFn: ({ id, peerId, label }) =>
      apiRequest<void>(
        `/api/users/${encodeURIComponent(id)}/wg/peers/${encodeURIComponent(peerId)}`,
        { method: 'PATCH', body: { label } },
      ),
    onSuccess: (_data, { id, peerId }) => {
      qc.invalidateQueries({ queryKey: queryKeys.userWgPeers(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userWgPeer(id, peerId) });
    },
  });
}

export function useUserWgPeerRateQuery(
  id: string,
  peerId: string,
  opts?: Partial<UseQueryOptions<{ kbps: number }, ApiError>>,
) {
  return useQuery<{ kbps: number }, ApiError>({
    queryKey: queryKeys.userWgPeerRate(id, peerId),
    queryFn: () =>
      apiRequest<{ kbps: number }>(
        `/api/users/${encodeURIComponent(id)}/wg/peers/${encodeURIComponent(peerId)}/rate`,
      ),
    enabled: !!id && !!peerId,
    ...opts,
  });
}

export function useUpdateUserWgPeerRateMutation() {
  const qc = useQueryClient();
  return useMutation<void, ApiError, { id: string; peerId: string; kbps: number }>({
    mutationFn: ({ id, peerId, kbps }) =>
      apiRequest<void>(
        `/api/users/${encodeURIComponent(id)}/wg/peers/${encodeURIComponent(peerId)}/rate`,
        { method: 'PUT', body: { kbps } },
      ),
    onSuccess: (_data, { id, peerId }) => {
      qc.invalidateQueries({ queryKey: queryKeys.userWg(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userWgRate(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userWgPeers(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userWgPeer(id, peerId) });
      qc.invalidateQueries({ queryKey: queryKeys.userWgPeerRate(id, peerId) });
      qc.invalidateQueries({ queryKey: queryKeys.wgStatus });
      qc.invalidateQueries({ queryKey: queryKeys.status });
    },
  });
}

// ---- per-peer QUIC obfuscation tunnel ----
//
// Disable the per-peer QUIC tunnel and fetch the PSK-less profile JSON.
// PSK-bearing enable / rotate responses are requested directly by the
// tunnel component so they never enter TanStack Query's mutation cache.

function invalidatePeerTunnel(
  qc: ReturnType<typeof useQueryClient>,
  id: string,
  peerId: string,
) {
  qc.invalidateQueries({ queryKey: queryKeys.userWgPeers(id) });
  qc.invalidateQueries({ queryKey: queryKeys.userWgPeer(id, peerId) });
  qc.invalidateQueries({ queryKey: queryKeys.userWgQuicProfile(id, peerId) });
}

export function useDisableUserWgPeerTunnelMutation() {
  const qc = useQueryClient();
  return useMutation<void, ApiError, { id: string; peerId: string }>({
    mutationFn: ({ id, peerId }) =>
      apiRequest<void>(
        `/api/users/${encodeURIComponent(id)}/wg/peers/${encodeURIComponent(peerId)}/tunnel`,
        { method: 'DELETE' },
      ),
    onSuccess: (_data, { id, peerId }) => invalidatePeerTunnel(qc, id, peerId),
  });
}

export function useUserWgPeerProfileQuery(
  id: string,
  peerId: string,
  opts?: Partial<UseQueryOptions<WgQuicProfile, ApiError>>,
) {
  return useQuery<WgQuicProfile, ApiError>({
    queryKey: queryKeys.userWgQuicProfile(id, peerId),
    queryFn: () =>
      apiRequest<WgQuicProfile>(
        `/api/users/${encodeURIComponent(id)}/wg/peers/${encodeURIComponent(peerId)}/profile`,
        { query: { mode: 'quic' } },
      ),
    enabled: !!id && !!peerId,
    ...opts,
  });
}

export function useUserWgPeerTrafficQuery(
  id: string,
  peerId: string,
  since?: number,
  limit?: number,
  opts?: Partial<UseQueryOptions<WgPeerTraffic, ApiError>>,
) {
  return useQuery<WgPeerTraffic, ApiError>({
    queryKey: queryKeys.userWgPeerTraffic(id, peerId, since, limit),
    queryFn: () =>
      apiRequest<WgPeerTraffic>(
        `/api/users/${encodeURIComponent(id)}/wg/peers/${encodeURIComponent(peerId)}/traffic`,
        { query: { since, limit } },
      ),
    enabled: !!id && !!peerId,
    ...opts,
  });
}

// ---- per-user proxy ----

export function useUserProxyDetailQuery(
  id: string,
  opts?: Partial<UseQueryOptions<UserProxyDetail, ApiError>>,
) {
  return useQuery<UserProxyDetail, ApiError>({
    queryKey: queryKeys.userProxy(id),
    queryFn: () => apiRequest<UserProxyDetail>(`/api/users/${encodeURIComponent(id)}/proxy`),
    enabled: !!id,
    ...opts,
  });
}

export function useEnableUserProxyMutation() {
  const qc = useQueryClient();
  return useMutation<UserProxyEnabled, ApiError, string>({
    mutationFn: (id) =>
      apiRequest<UserProxyEnabled>(`/api/users/${encodeURIComponent(id)}/proxy`, {
        method: 'POST',
      }),
    onSuccess: (_data, id) => {
      qc.invalidateQueries({ queryKey: queryKeys.users });
      qc.invalidateQueries({ queryKey: queryKeys.user(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userProxy(id) });
      qc.invalidateQueries({ queryKey: queryKeys.proxyStatus });
      qc.invalidateQueries({ queryKey: queryKeys.status });
    },
  });
}

export function useDisableUserProxyMutation() {
  const qc = useQueryClient();
  return useMutation<UserProtocolAck, ApiError, string>({
    mutationFn: (id) =>
      apiRequest<UserProtocolAck>(`/api/users/${encodeURIComponent(id)}/proxy`, {
        method: 'DELETE',
      }),
    onSuccess: (_data, id) => {
      qc.invalidateQueries({ queryKey: queryKeys.users });
      qc.invalidateQueries({ queryKey: queryKeys.user(id) });
      qc.invalidateQueries({ queryKey: queryKeys.userProxy(id) });
      qc.invalidateQueries({ queryKey: queryKeys.proxyStatus });
      qc.invalidateQueries({ queryKey: queryKeys.status });
    },
  });
}

export function useRotateUserProxyMutation() {
  const qc = useQueryClient();
  return useMutation<UserProxyEnabled, ApiError, string>({
    mutationFn: (id) =>
      apiRequest<UserProxyEnabled>(`/api/users/${encodeURIComponent(id)}/proxy/rotate`, {
        method: 'POST',
      }),
    onSuccess: (_data, id) => {
      qc.invalidateQueries({ queryKey: queryKeys.userProxy(id) });
    },
  });
}
