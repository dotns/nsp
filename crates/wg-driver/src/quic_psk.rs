use std::sync::Arc;

use async_trait::async_trait;
use nsp_core::crypto::MasterKey;
use nsp_db::{tunnel_psk_lookup_hash, Pool, ServerConfigRepo, WgRepo};
use nsp_quic_tun::{BridgeSlotKey, PskIdentity, PskResolveError, PskResolver as QuicPskResolver};
use subtle::ConstantTimeEq as _;
use tokio::sync::OnceCell;

const DENIAL_PSK_KEY: &str = "tunnel.denial_psk_enc";

#[derive(Debug)]
pub struct SqlitePskResolver {
    pool: Pool,
    master_key: Arc<MasterKey>,
    denial_ciphertext: OnceCell<Vec<u8>>,
}

impl SqlitePskResolver {
    #[must_use]
    pub fn new(pool: Pool, master_key: Arc<MasterKey>) -> Self {
        Self {
            pool,
            master_key,
            denial_ciphertext: OnceCell::new(),
        }
    }

    async fn denial_ciphertext(&self) -> Result<&Vec<u8>, PskResolveError> {
        self.denial_ciphertext
            .get_or_try_init(|| async {
                let repo = ServerConfigRepo::new(&self.pool);
                if let Some(existing) = repo.get(DENIAL_PSK_KEY).await.map_err(storage)? {
                    return Ok(existing);
                }

                let sealed = self
                    .master_key
                    .data_key()
                    .seal(&[0u8; 32])
                    .map_err(|e| PskResolveError::Storage(format!("seal denial PSK: {e}")))?;
                sqlx::query("INSERT OR IGNORE INTO server_config(key, value) VALUES (?, ?)")
                    .bind(DENIAL_PSK_KEY)
                    .bind(sealed.as_slice())
                    .execute(&self.pool)
                    .await
                    .map_err(|e| PskResolveError::Storage(e.to_string()))?;
                repo.get(DENIAL_PSK_KEY)
                    .await
                    .map_err(storage)?
                    .ok_or_else(|| PskResolveError::Storage("denial PSK init failed".into()))
            })
            .await
    }

    fn decrypt_and_compare(&self, ciphertext: &[u8], psk: &[u8; 32]) -> bool {
        let Ok(plain) = self.master_key.data_key().open(ciphertext) else {
            return false;
        };
        let Ok(candidate) = <[u8; 32]>::try_from(plain.as_slice()) else {
            return false;
        };
        bool::from(candidate.ct_eq(psk))
    }
}

#[async_trait]
impl QuicPskResolver for SqlitePskResolver {
    async fn resolve(&self, psk: &[u8; 32]) -> Result<Option<PskIdentity>, PskResolveError> {
        let pepper = ServerConfigRepo::new(&self.pool)
            .tunnel_lookup_pepper_or_init()
            .await
            .map_err(storage)?;
        let hash = tunnel_psk_lookup_hash(&pepper, psk);
        let lookup = WgRepo::new(&self.pool)
            .lookup_peer_by_tunnel_psk_hash(&hash)
            .await
            .map_err(storage)?;

        match lookup {
            Some(row) if self.decrypt_and_compare(&row.tunnel_psk_enc, psk) => {
                Ok(Some(PskIdentity {
                    peer_id: row.peer_id,
                    bridge_slot_key: BridgeSlotKey(row.tunnel_psk_lookup_hash),
                }))
            }
            Some(_) => Ok(None),
            None => {
                let denial = self.denial_ciphertext().await?;
                // Best effort only: SQLite lookup timing, cache warmth, and async scheduling
                // still vary. The important property is that a hash miss performs the same
                // decrypt + fixed-length ct-compare shape as a hash hit before returning.
                let _ = self.decrypt_and_compare(denial, psk);
                Ok(None)
            }
        }
    }
}

fn storage(err: nsp_db::DbError) -> PskResolveError {
    PskResolveError::Storage(err.to_string())
}
