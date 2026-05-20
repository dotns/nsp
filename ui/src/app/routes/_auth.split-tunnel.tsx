import { createFileRoute } from '@tanstack/react-router';
import { SplitTunnelPage } from '@/features/split-tunnel/split-tunnel-page';

export const Route = createFileRoute('/_auth/split-tunnel')({
  component: SplitTunnelPage,
});
