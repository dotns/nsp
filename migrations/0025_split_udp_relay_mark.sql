ALTER TABLE split_tunnel_settings
ADD COLUMN mark_udp_relay INTEGER NOT NULL DEFAULT 258 CHECK (mark_udp_relay > 0);
