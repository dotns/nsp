import type { ReactNode } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { createContext, use, useEffect } from 'react';
import { useToaster } from '@/shared/components/ui/toast';
import { queryKeys } from '@/shared/lib/query-keys';

const ManagedModeContext = createContext<'managed' | 'standalone' | 'unknown'>('standalone');

export const MANAGED_OWNERSHIP_MESSAGE = 'Business settings are managed by the control center.';
export const MANAGED_OWNERSHIP_EVENT = 'managed-ownership-conflict';

export function ManagedModeProvider({ mode, children }: {
  mode: 'managed' | 'standalone' | 'unknown';
  children: ReactNode;
}) {
  const client = useQueryClient();
  const toaster = useToaster();
  useEffect(() => {
    const onConflict = () => {
      toaster.error(MANAGED_OWNERSHIP_MESSAGE);
      void client.invalidateQueries({ queryKey: queryKeys.status });
    };
    window.addEventListener(MANAGED_OWNERSHIP_EVENT, onConflict);
    return () => window.removeEventListener(MANAGED_OWNERSHIP_EVENT, onConflict);
  }, [client, toaster]);
  return <ManagedModeContext value={mode}>{children}</ManagedModeContext>;
}

export function useManagedMode(): boolean {
  return use(ManagedModeContext) !== 'standalone';
}

export function ManagedBanner() {
  if (use(ManagedModeContext) !== 'managed')
    return null;
  return (
    <div role="status" className="border-b border-amber-300 bg-amber-50 px-4 py-2 text-center text-sm text-amber-900 dark:border-amber-500/40 dark:bg-amber-500/10 dark:text-amber-200">
      {MANAGED_OWNERSHIP_MESSAGE}
    </div>
  );
}
