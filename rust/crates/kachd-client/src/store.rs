//! A per-origin SQLite database containing authenticated, account-scoped records.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit,
};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use parking_lot::Mutex;
use rand::{rngs::OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{api::Origin, ClientError, Result};

const INSTANCE: &str = "instance";
const NONCE_LEN: usize = 12;

pub struct LocalStore {
    connection: Mutex<Connection>,
    origin: Origin,
    key: Zeroizing<[u8; 32]>,
    path: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct OutboxItem {
    pub id: Uuid,
    pub route: OutboxRoute,
    pub body: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "targetId", rename_all = "snake_case")]
pub enum OutboxRoute {
    ChannelMessage(Uuid),
    ConversationMessage(Uuid),
}

impl LocalStore {
    pub fn open(
        storage_dir: impl AsRef<Path>,
        origin: Origin,
        storage_key_b64: &str,
    ) -> Result<Self> {
        let key = decode_key(storage_key_b64)?;
        std::fs::create_dir_all(storage_dir.as_ref())?;
        let hash = Sha256::digest(origin.as_str());
        let name: String = hash[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let path = storage_dir.as_ref().join(format!("kachd_{name}.sqlite"));
        let mut connection = Connection::open(&path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA secure_delete = ON;
             CREATE TABLE IF NOT EXISTS records (
                 scope TEXT NOT NULL,
                 bucket TEXT NOT NULL,
                 name TEXT NOT NULL,
                 sealed BLOB NOT NULL,
                 PRIMARY KEY (scope, bucket, name)
             );",
        )?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let canonical = origin.as_str();
        if let Some(marker) = read_row(&tx, INSTANCE, "instance", "origin")? {
            let marker = unseal(&key, canonical, INSTANCE, "instance", "origin", &marker)?;
            if marker.as_slice() != canonical.as_bytes() {
                return Err(ClientError::Seal);
            }
        } else {
            let marker = seal(
                &key,
                canonical,
                INSTANCE,
                "instance",
                "origin",
                canonical.as_bytes(),
            )?;
            write_row(&tx, INSTANCE, "instance", "origin", &marker)?;
        }
        tx.commit()?;
        Ok(Self {
            connection: Mutex::new(connection),
            origin,
            key,
            path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    pub fn put_cache<T: Serialize>(&self, account: Uuid, resource: &str, data: &T) -> Result<()> {
        // Resource keys can contain cursors supplied by the server.
        self.put(
            &account.to_string(),
            "cache",
            &fingerprint(resource.as_bytes()),
            data,
        )
    }

    pub fn cache<T: DeserializeOwned>(&self, account: Uuid, resource: &str) -> Result<Option<T>> {
        self.get(
            &account.to_string(),
            "cache",
            &fingerprint(resource.as_bytes()),
        )
    }

    pub fn put_session<T: Serialize>(&self, account: Uuid, metadata: &T) -> Result<()> {
        self.put(&account.to_string(), "session", "metadata", metadata)
    }

    pub fn session<T: DeserializeOwned>(&self, account: Uuid) -> Result<Option<T>> {
        self.get(&account.to_string(), "session", "metadata")
    }

    pub fn clear_session(&self, account: Uuid) -> Result<()> {
        self.delete(&account.to_string(), "session", "metadata")
    }

    /// The device-scoped MLS records use "<account UUID>:<device>" in the same database.
    pub fn forget_account(&self, account: Uuid) -> Result<()> {
        self.connection.lock().execute(
            "DELETE FROM records WHERE scope = ?1 OR scope GLOB (?1 || ':*')",
            [account.to_string()],
        )?;
        Ok(())
    }

    pub fn put_draft(&self, account: Uuid, target: Uuid, text: &str) -> Result<()> {
        self.put(&account.to_string(), "draft", &target.to_string(), &text)
    }

    pub fn draft(&self, account: Uuid, target: Uuid) -> Result<Option<String>> {
        self.get(&account.to_string(), "draft", &target.to_string())
    }

    pub fn remove_draft(&self, account: Uuid, target: Uuid) -> Result<()> {
        self.delete(&account.to_string(), "draft", &target.to_string())
    }

    pub fn enqueue(&self, account: Uuid, item: &OutboxItem) -> Result<()> {
        let scope = account.to_string();
        let name = item.id.to_string();
        let mut connection = self.connection.lock();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(existing) = read_row(&tx, &scope, "outbox", &name)? {
            if self.decode::<OutboxItem>(&scope, "outbox", &name, &existing)? != *item {
                return Err(ClientError::StateConflict);
            }
        } else {
            let bytes = self.encode(&scope, "outbox", &name, item)?;
            write_row(&tx, &scope, "outbox", &name, &bytes)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn outbox(&self, account: Uuid) -> Result<Vec<OutboxItem>> {
        self.list(&account.to_string(), "outbox")
    }

    pub fn remove_outbox_item(&self, account: Uuid, id: Uuid) -> Result<()> {
        self.delete(&account.to_string(), "outbox", &id.to_string())
    }

    pub fn put_read_cursor<T: Serialize>(
        &self,
        account: Uuid,
        target: Uuid,
        cursor: &T,
    ) -> Result<()> {
        self.put(
            &account.to_string(),
            "read_cursor",
            &target.to_string(),
            cursor,
        )
    }

    pub fn read_cursor<T: DeserializeOwned>(
        &self,
        account: Uuid,
        target: Uuid,
    ) -> Result<Option<T>> {
        self.get(&account.to_string(), "read_cursor", &target.to_string())
    }

    pub(crate) fn get<T: DeserializeOwned>(
        &self,
        scope: &str,
        bucket: &str,
        name: &str,
    ) -> Result<Option<T>> {
        read_row(&self.connection.lock(), scope, bucket, name)?
            .map(|bytes| self.decode(scope, bucket, name, &bytes))
            .transpose()
    }

    pub(crate) fn put<T: Serialize>(
        &self,
        scope: &str,
        bucket: &str,
        name: &str,
        value: &T,
    ) -> Result<()> {
        let bytes = self.encode(scope, bucket, name, value)?;
        write_row(&self.connection.lock(), scope, bucket, name, &bytes)
    }

    pub(crate) fn get_or_insert<T: Serialize + DeserializeOwned>(
        &self,
        scope: &str,
        bucket: &str,
        name: &str,
        initial: T,
    ) -> Result<T> {
        let mut connection = self.connection.lock();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let value = if let Some(existing) = read_row(&tx, scope, bucket, name)? {
            self.decode(scope, bucket, name, &existing)?
        } else {
            let bytes = self.encode(scope, bucket, name, &initial)?;
            write_row(&tx, scope, bucket, name, &bytes)?;
            initial
        };
        tx.commit()?;
        Ok(value)
    }

    pub(crate) fn delete(&self, scope: &str, bucket: &str, name: &str) -> Result<()> {
        self.connection.lock().execute(
            "DELETE FROM records WHERE scope=?1 AND bucket=?2 AND name=?3",
            params![scope, bucket, name],
        )?;
        Ok(())
    }

    pub(crate) fn list<T: DeserializeOwned>(&self, scope: &str, bucket: &str) -> Result<Vec<T>> {
        let connection = self.connection.lock();
        let mut query = connection.prepare(
            "SELECT name, sealed FROM records WHERE scope=?1 AND bucket=?2 ORDER BY rowid",
        )?;
        let mut rows = query.query(params![scope, bucket])?;
        let mut values = Vec::new();
        while let Some(row) = rows.next()? {
            values.push(self.decode(
                scope,
                bucket,
                row.get_ref(0)?.as_str().map_err(|_| ClientError::Seal)?,
                &row.get::<_, Vec<u8>>(1)?,
            )?);
        }
        Ok(values)
    }

    /// Writes several sealed records in one SQLite transaction (all or nothing).
    pub(crate) fn put_all(&self, scope: &str, entries: &[(String, String, Value)]) -> Result<()> {
        let mut connection = self.connection.lock();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (bucket, name, value) in entries {
            let bytes = self.encode(scope, bucket, name, value)?;
            write_row(&tx, scope, bucket, name, &bytes)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Atomically add authenticated records without replacing existing local history.
    pub(crate) fn insert_missing<T: Serialize>(
        &self,
        scope: &str,
        bucket: &str,
        entries: &[(String, T)],
    ) -> Result<usize> {
        let mut connection = self.connection.lock();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut inserted = 0;
        for (name, value) in entries {
            let bytes = self.encode(scope, bucket, name, value)?;
            inserted += tx.execute(
                "INSERT INTO records(scope,bucket,name,sealed) VALUES(?1,?2,?3,?4)
                 ON CONFLICT(scope,bucket,name) DO NOTHING",
                params![scope, bucket, name, bytes],
            )?;
        }
        tx.commit()?;
        Ok(inserted)
    }

    fn encode<T: Serialize>(
        &self,
        scope: &str,
        bucket: &str,
        name: &str,
        value: &T,
    ) -> Result<Vec<u8>> {
        let bytes = Zeroizing::new(serde_json::to_vec(value)?);
        seal(&self.key, self.origin.as_str(), scope, bucket, name, &bytes)
    }

    fn decode<T: DeserializeOwned>(
        &self,
        scope: &str,
        bucket: &str,
        name: &str,
        bytes: &[u8],
    ) -> Result<T> {
        let bytes = unseal(&self.key, self.origin.as_str(), scope, bucket, name, bytes)?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

pub(crate) fn fingerprint(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        result.push(DIGITS[(byte >> 4) as usize] as char);
        result.push(DIGITS[(byte & 15) as usize] as char);
    }
    result
}

fn decode_key(value: &str) -> Result<Zeroizing<[u8; 32]>> {
    let invalid = || ClientError::Input("The storage key must encode exactly 32 bytes of base64");
    // Decode into an already guarded buffer, including on malformed-input paths.
    if !matches!(value.len(), 43 | 44) {
        return Err(invalid());
    }
    let mut decoded = Zeroizing::new([0; 33]);
    let size = [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD]
        .into_iter()
        .find_map(|engine| engine.decode_slice(value, &mut *decoded).ok())
        .ok_or_else(invalid)?;
    if size != 32 {
        return Err(invalid());
    }
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&decoded[..32]);
    Ok(key)
}

fn aad(origin: &str, scope: &str, bucket: &str, name: &str) -> Vec<u8> {
    let mut aad = b"kachd/local-store/v1\0".to_vec();
    for part in [origin, scope, bucket, name] {
        aad.extend_from_slice(&(part.len() as u64).to_be_bytes());
        aad.extend_from_slice(part.as_bytes());
    }
    aad
}

pub(crate) fn seal(
    key: &[u8; 32],
    origin: &str,
    scope: &str,
    bucket: &str,
    name: &str,
    data: &[u8],
) -> Result<Vec<u8>> {
    let mut nonce = [0; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let cipher = Aes256Gcm::new(key.into());
    let encrypted = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: data,
                aad: &aad(origin, scope, bucket, name),
            },
        )
        .map_err(|_| ClientError::Seal)?;
    let mut bytes = nonce.to_vec();
    bytes.extend(encrypted);
    Ok(bytes)
}

pub(crate) fn unseal(
    key: &[u8; 32],
    origin: &str,
    scope: &str,
    bucket: &str,
    name: &str,
    bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let (nonce, encrypted) = bytes
        .split_first_chunk::<NONCE_LEN>()
        .ok_or(ClientError::Seal)?;
    let cipher = Aes256Gcm::new(key.into());
    cipher
        .decrypt(
            nonce.into(),
            Payload {
                msg: encrypted,
                aad: &aad(origin, scope, bucket, name),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| ClientError::Seal)
}

fn read_row(
    connection: &Connection,
    scope: &str,
    bucket: &str,
    name: &str,
) -> Result<Option<Vec<u8>>> {
    Ok(connection
        .query_row(
            "SELECT sealed FROM records WHERE scope=?1 AND bucket=?2 AND name=?3",
            params![scope, bucket, name],
            |row| row.get(0),
        )
        .optional()?)
}

fn write_row(
    connection: &Connection,
    scope: &str,
    bucket: &str,
    name: &str,
    bytes: &[u8],
) -> Result<()> {
    connection.execute("INSERT INTO records(scope,bucket,name,sealed) VALUES(?1,?2,?3,?4) ON CONFLICT(scope,bucket,name) DO UPDATE SET sealed=excluded.sealed", params![scope, bucket, name, bytes])?;
    Ok(())
}
