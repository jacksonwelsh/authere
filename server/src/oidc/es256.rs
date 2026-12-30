//! A P-256 key for OIDC clients whose ID-token validators cannot consume Ed25519.

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use jsonwebtoken::EncodingKey;
use sqlx::{SqliteConnection, query};
use uuid::Uuid;

use crate::errors::AppError;
use crate::user::auth::token::{decrypt_private_key, encrypt_private_key, get_kek};

pub struct Es256Key {
    pub(crate) kid: Uuid,
    pub(crate) signing: EncodingKey,
    /// Uncompressed SEC 1 public key: 0x04 followed by 32-byte X and Y coordinates.
    pub(crate) public: [u8; 65],
}

impl Es256Key {
    pub fn generate() -> Result<Self, AppError> {
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
            .map_err(|_| AppError::InternalError("Could not generate OIDC ES256 key".into()))?;
        Self::from_pair(Uuid::now_v7(), pair)
    }

    fn from_pair(kid: Uuid, pair: EcdsaKeyPair) -> Result<Self, AppError> {
        let pkcs8 = pair
            .to_pkcs8v1()
            .map_err(|_| AppError::InternalError("Could not encode OIDC ES256 key".into()))?;
        let public = pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| AppError::InternalError("Invalid OIDC ES256 public key".into()))?;
        Ok(Self {
            kid,
            signing: EncodingKey::from_ec_der(pkcs8.as_ref()),
            public,
        })
    }

    pub async fn load_or_create(conn: &mut SqliteConnection) -> Result<Self, AppError> {
        Self::load_with_kek(conn, &get_kek()?).await
    }

    async fn load_with_kek(conn: &mut SqliteConnection, kek: &[u8; 32]) -> Result<Self, AppError> {
        let existing = query!("SELECT id FROM keys WHERE name = 'oidc-es256'")
            .fetch_optional(&mut *conn)
            .await?;
        if existing.is_none() {
            let key = Self::generate()?;
            let (encrypted, nonce) = encrypt_private_key(key.signing.inner(), kek)?;
            let public = key.public.as_slice();
            let nonce = nonce.as_slice();
            // Concurrent starters must all load the winning key.
            query!(
                "INSERT INTO keys (id, name, public_key, private_key, key_nonce)
                 VALUES (?, 'oidc-es256', ?, ?, ?) ON CONFLICT DO NOTHING",
                key.kid,
                public,
                encrypted,
                nonce
            )
            .execute(&mut *conn)
            .await?;
        }

        let row = query!(
            r#"SELECT id as "id: Uuid", public_key, private_key, key_nonce
               FROM keys WHERE name = 'oidc-es256'"#
        )
        .fetch_one(conn)
        .await?;
        let nonce = row
            .key_nonce
            .as_deref()
            .and_then(|n| n.try_into().ok())
            .ok_or_else(|| AppError::InternalError("Invalid OIDC ES256 key nonce".into()))?;
        let pkcs8 = decrypt_private_key(&row.private_key, nonce, kek)?;
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8)
            .map_err(|_| AppError::InternalError("Invalid OIDC ES256 private key".into()))?;
        if pair.public_key().as_ref() != row.public_key {
            return Err(AppError::InternalError("OIDC ES256 key mismatch".into()));
        }
        Self::from_pair(row.id, pair)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::Connection;

    #[tokio::test]
    async fn persists_an_encrypted_key_and_rejects_bad_key_material() {
        let mut db = SqliteConnection::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("../migrations").run(&mut db).await.unwrap();
        let first = Es256Key::load_with_kek(&mut db, &[1; 32]).await.unwrap();
        let row = query!("SELECT private_key, key_nonce FROM keys WHERE name='oidc-es256'")
            .fetch_one(&mut db)
            .await
            .unwrap();
        assert_ne!(row.private_key, first.signing.inner());
        assert_eq!(row.key_nonce.unwrap().len(), 12);
        assert!(Es256Key::load_with_kek(&mut db, &[2; 32]).await.is_err());
        let next = Es256Key::load_with_kek(&mut db, &[1; 32]).await.unwrap();
        assert_eq!(first.kid, next.kid);
        assert_eq!(first.public, next.public);
        query!("UPDATE keys SET public_key = zeroblob(65) WHERE name='oidc-es256'")
            .execute(&mut db)
            .await
            .unwrap();
        assert!(Es256Key::load_with_kek(&mut db, &[1; 32]).await.is_err());
        query!("UPDATE keys SET key_nonce = NULL WHERE name='oidc-es256'")
            .execute(&mut db)
            .await
            .unwrap();
        assert!(Es256Key::load_with_kek(&mut db, &[1; 32]).await.is_err());
    }
}
