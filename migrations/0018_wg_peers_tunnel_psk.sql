ALTER TABLE wg_peers ADD COLUMN tunnel_psk_enc BLOB;
ALTER TABLE wg_peers ADD COLUMN tunnel_psk_lookup_hash BLOB;
ALTER TABLE wg_peers ADD COLUMN tunnel_enabled INTEGER NOT NULL DEFAULT 0;

CREATE UNIQUE INDEX IF NOT EXISTS idx_wg_peers_tunnel_lookup_hash
  ON wg_peers(tunnel_psk_lookup_hash)
  WHERE tunnel_psk_lookup_hash IS NOT NULL;
