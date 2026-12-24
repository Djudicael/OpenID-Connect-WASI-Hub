use crate::connection::Connection;
use crate::mapper;
use oidc_core::OidcError;
use oidc_core::models::RealmSigningKeys;
use uuid::Uuid;

/// Public-only signing key components for a realm (used by JWKS endpoints).
#[derive(Debug, Clone)]
pub struct RealmPublicSigningKeys {
    pub rsa_kid: String,
    pub rsa_public_n: String,
    pub rsa_public_e: String,
    pub ed25519_kid: String,
    pub ed25519_public_x: String,
    pub ml_dsa_65_kid: Option<String>,
    pub ml_dsa_65_public_key: Option<String>,
}

/// PostgreSQL implementation of the RealmSigningKeys repository.
pub struct RealmSigningKeysRepo;

impl RealmSigningKeysRepo {
    /// Look up a realm's public signing keys by realm name in a single SQL query.
    ///
    /// Returns:
    /// - `Ok(None)` if no active realm with `realm_name` exists.
    /// - `Ok(Some(None))` if the realm exists but has no custom signing keys.
    /// - `Ok(Some(Some(keys)))` if the realm and its public keys exist.
    pub async fn find_public_by_realm_name(
        &self,
        conn: &mut Connection,
        realm_name: &str,
    ) -> Result<Option<Option<RealmPublicSigningKeys>>, OidcError> {
        let sql = r#"
            SELECT r.id,
                   k.rsa_kid, k.rsa_public_n, k.rsa_public_e,
                   k.ed25519_kid, k.ed25519_public_x,
                   k.ml_dsa_65_kid, k.ml_dsa_65_public_key
            FROM realms r
            LEFT JOIN realm_signing_keys k ON k.realm_id = r.id
            WHERE r.name = $1 AND r.deleted_at IS NULL
        "#;
        let Some(row) = conn
            .query_one_params(sql, &[&realm_name])
            .await
            .map_err(mapper::pg_err)?
        else {
            return Ok(None);
        };

        let Some(rsa_kid) = mapper::opt_string(&row, 1)? else {
            return Ok(Some(None));
        };

        Ok(Some(Some(RealmPublicSigningKeys {
            rsa_kid,
            rsa_public_n: mapper::string(&row, 2)?,
            rsa_public_e: mapper::string(&row, 3)?,
            ed25519_kid: mapper::string(&row, 4)?,
            ed25519_public_x: mapper::string(&row, 5)?,
            ml_dsa_65_kid: mapper::opt_string(&row, 6)?,
            ml_dsa_65_public_key: mapper::opt_string(&row, 7)?,
        })))
    }

    /// Find signing keys for a realm by its ID.
    pub async fn find_by_realm_id(
        &self,
        conn: &mut Connection,
        realm_id: Uuid,
    ) -> Result<Option<RealmSigningKeys>, OidcError> {
        let sql = r#"
            SELECT realm_id, rsa_private_pem, rsa_kid, rsa_public_n, rsa_public_e,
                   ed25519_private_pem, ed25519_kid, ed25519_public_x, created_at, updated_at,
                   ml_dsa_65_private_pem, ml_dsa_65_kid, ml_dsa_65_public_key
            FROM realm_signing_keys
            WHERE realm_id = $1
        "#;
        let row = conn
            .query_one_params(sql, &[&realm_id])
            .await
            .map_err(mapper::pg_err)?;
        row.map(|r| Self::map_row(&r)).transpose()
    }

    /// Insert new realm signing keys.
    pub async fn create(
        &self,
        conn: &mut Connection,
        entity: &RealmSigningKeys,
    ) -> Result<(), OidcError> {
        let sql = r#"
            INSERT INTO realm_signing_keys (
                realm_id, rsa_private_pem, rsa_kid, rsa_public_n, rsa_public_e,
                ed25519_private_pem, ed25519_kid, ed25519_public_x, created_at, updated_at,
                ml_dsa_65_private_pem, ml_dsa_65_kid, ml_dsa_65_public_key
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        "#;
        conn.execute_params(
            sql,
            &[
                &entity.realm_id,
                &entity.rsa_private_pem,
                &entity.rsa_kid,
                &entity.rsa_public_n,
                &entity.rsa_public_e,
                &entity.ed25519_private_pem,
                &entity.ed25519_kid,
                &entity.ed25519_public_x,
                &mapper::ts(entity.created_at),
                &mapper::ts(entity.updated_at),
                &entity.ml_dsa_65_private_pem,
                &entity.ml_dsa_65_kid,
                &entity.ml_dsa_65_public_key,
            ],
        )
        .await
        .map_err(mapper::pg_err)?;
        Ok(())
    }

    /// Update existing realm signing keys.
    pub async fn update(
        &self,
        conn: &mut Connection,
        entity: &RealmSigningKeys,
    ) -> Result<(), OidcError> {
        let sql = r#"
            UPDATE realm_signing_keys SET
                rsa_private_pem = $1,
                rsa_kid = $2,
                rsa_public_n = $3,
                rsa_public_e = $4,
                ed25519_private_pem = $5,
                ed25519_kid = $6,
                ed25519_public_x = $7,
                updated_at = $8,
                ml_dsa_65_private_pem = $9,
                ml_dsa_65_kid = $10,
                ml_dsa_65_public_key = $11
            WHERE realm_id = $12
        "#;
        conn.execute_params(
            sql,
            &[
                &entity.rsa_private_pem,
                &entity.rsa_kid,
                &entity.rsa_public_n,
                &entity.rsa_public_e,
                &entity.ed25519_private_pem,
                &entity.ed25519_kid,
                &entity.ed25519_public_x,
                &mapper::ts(entity.updated_at),
                &entity.ml_dsa_65_private_pem,
                &entity.ml_dsa_65_kid,
                &entity.ml_dsa_65_public_key,
                &entity.realm_id,
            ],
        )
        .await
        .map_err(mapper::pg_err)?;
        Ok(())
    }

    /// Delete signing keys for a realm.
    pub async fn delete_by_realm_id(
        &self,
        conn: &mut Connection,
        realm_id: Uuid,
    ) -> Result<(), OidcError> {
        let sql = "DELETE FROM realm_signing_keys WHERE realm_id = $1";
        conn.execute_params(sql, &[&realm_id])
            .await
            .map_err(mapper::pg_err)?;
        Ok(())
    }

    fn map_row(row: &wasi_pg_client::Row) -> Result<RealmSigningKeys, OidcError> {
        Ok(RealmSigningKeys {
            realm_id: mapper::uuid(row, 0)?,
            rsa_private_pem: mapper::string(row, 1)?,
            rsa_kid: mapper::string(row, 2)?,
            rsa_public_n: mapper::string(row, 3)?,
            rsa_public_e: mapper::string(row, 4)?,
            ed25519_private_pem: mapper::string(row, 5)?,
            ed25519_kid: mapper::string(row, 6)?,
            ed25519_public_x: mapper::string(row, 7)?,
            ml_dsa_65_private_pem: mapper::opt_string(row, 10)?,
            ml_dsa_65_kid: mapper::opt_string(row, 11)?,
            ml_dsa_65_public_key: mapper::opt_string(row, 12)?,
            created_at: mapper::datetime(row, 8)?,
            updated_at: mapper::datetime(row, 9)?,
        })
    }
}
