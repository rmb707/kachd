//! User-mediated, single-conversation text transfer. The file is never uploaded.
//! Only the visible timeline and enrolled devices are read from the server. This
//! does not copy MLS state, admit a device, or recover a lost signing key.
use std::collections::HashMap;

use bip39::{Language, Mnemonic};
use ed25519_dalek::{Signature, VerifyingKey};
use rand::{rngs::OsRng, RngCore};

use super::*;
use crate::{
    api::{Collection, CursorQuery},
    store::{seal, unseal},
};

const DOMAIN: &str = "kachd/private-text-transfer/v1";
const SIGNATURE_BYTES: usize = 64;
const MAX_PAGES: usize = 100;
pub const MAX_HISTORY_BYTES: usize = 16 * 1024 * 1024;
const INVALID: ClientError =
    ClientError::Input("Check the file, 24 words, account, server and conversation.");
const TOO_LARGE: ClientError =
    ClientError::Input("History exceeds the transfer limit (10,000 rows or 16 MiB).");

// Deliberately no Debug, Clone or Serialize on the phrase-bearing result.
pub struct HistoryExport {
    pub file: Vec<u8>,
    pub words: Zeroizing<String>,
    pub count: usize,
}

pub struct HistoryImport {
    pub inserted: usize,
    pub skipped: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Text {
    row: Uuid,
    sender: Uuid,
    reply: Option<Uuid>,
    body: String,
}
impl Drop for Text {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}

fn bucket(conversation: Uuid) -> String {
    format!("transferred_text:{conversation}")
}

fn signature_input(encrypted: &[u8]) -> Vec<u8> {
    let mut input = DOMAIN.as_bytes().to_vec();
    input.extend_from_slice(&Sha256::digest(encrypted));
    input
}

fn phrase_key(words: &str) -> Result<Zeroizing<[u8; 32]>> {
    if words.len() > 512 {
        return Err(INVALID);
    }
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, words).map_err(|_| INVALID)?;
    let (bytes, len) = mnemonic.to_entropy_array();
    let bytes = Zeroizing::new(bytes);
    if len != 32 {
        return Err(INVALID);
    }
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&bytes[..32]);
    Ok(key)
}

impl MlsManager {
    pub(super) fn reveal_transferred(&self, item: &mut DmMessageItem) -> Result<()> {
        let Some(ciphertext) = &item.ciphertext_b64 else {
            return Ok(());
        };
        let text: Option<Text> = self.store.get(
            &self.scope(),
            &bucket(item.conversation_id),
            &cipher_key(ciphertext),
        )?;
        if let Some(mut t) = text.filter(|t| t.row == item.id && t.sender == item.sender_id) {
            item.content = std::mem::take(&mut t.body);
            item.reply_to_id = t.reply.or(item.reply_to_id);
            item.ciphertext_b64 = None;
        }
        Ok(())
    }

    // No cached membership or local plaintext search: a blocked, removed or
    // deleted message must not be exported or restored. Refuse partial paging.
    async fn visit_history(
        &self,
        api: &ApiClient,
        conv: &DmConversationSummary,
        mut visit: impl FnMut(DmMessageItem, String) -> Result<()>,
    ) -> Result<()> {
        self.check_origin(api)?;
        if !self.is_enrolled() || conv.encryption_mode != "openmls-v1" {
            return Err(ClientError::Input(
                "Set up private messaging on both devices first.",
            ));
        }
        let mut cursor: Option<String> = None;
        let mut seen = BTreeSet::new();
        for _ in 0..MAX_PAGES {
            let query = CursorQuery {
                cursor: cursor.as_deref(),
                limit: Some(100),
            };
            let page = if conv.kind == "group" {
                api.list_group_messages(conv.id, &query).await?
            } else {
                api.list_dm_messages(conv.id, &query).await?
            };
            let (rows, next) = match page {
                Collection::Items(rows) => (rows, None),
                Collection::Page(p) if p.has_more == p.next_cursor.is_some() => {
                    (p.items, p.next_cursor)
                }
                _ => return Err(ClientError::Protocol("Incomplete private message page")),
            };
            if rows.len() > 100 {
                return Err(TOO_LARGE);
            }
            for row in rows {
                if row.conversation_id != conv.id || !seen.insert(row.id) {
                    return Err(ClientError::Protocol(
                        "Unexpected message in private history",
                    ));
                }
                if row.deleted_at.is_some() || row.encryption_mode != "openmls-v1" {
                    continue;
                }
                if let Some(ciphertext) = &row.ciphertext_b64 {
                    let key = cipher_key(ciphertext);
                    visit(row, key)?;
                }
            }
            if next.is_none() {
                return Ok(());
            }
            cursor = next;
        }
        Err(TOO_LARGE)
    }

    // Require a currently active source device for this account as well as a
    // matching key for this installation. A phrase alone cannot forge history.
    async fn verify_source(&self, api: &ApiClient, file: &[u8]) -> Result<()> {
        let (sig, sealed) = file.split_first_chunk::<SIGNATURE_BYTES>().ok_or(INVALID)?;
        let signature = Signature::from_bytes(sig);
        let input = signature_input(sealed);
        let devices = api.secure().device_list().await?;
        let local_key = self.signing_key()?.verifying_key();
        let mut local = false;
        let mut verified = false;
        for d in devices.devices {
            if d.status != "active" || d.user_id != self.account {
                continue;
            }
            let Ok(bytes) = STANDARD.decode(&d.signing_public_key_b64) else {
                continue;
            };
            let Ok(key) = VerifyingKey::try_from(bytes.as_slice()) else {
                continue;
            };
            local |= d.device_id == self.device.to_string() && key == local_key;
            verified |= key.verify_strict(&input, &signature).is_ok();
        }
        if devices.user_id != self.account || !local || !verified {
            return Err(ClientError::Input(
                "Could not verify the transfer. Both devices must still be active on this account.",
            ));
        }
        Ok(())
    }

    pub(crate) async fn export_history(
        &self,
        api: &ApiClient,
        conv: &DmConversationSummary,
    ) -> Result<HistoryExport> {
        let mut rows = vec![];
        let mut size = 0;
        self.visit_history(api, conv, |mut row, key| {
            self.reveal(&mut row)?;
            if row.ciphertext_b64.is_none() {
                let text = Text {
                    row: row.id,
                    sender: row.sender_id,
                    reply: row.reply_to_id,
                    body: row.content,
                };
                size += text.body.len() + key.len();
                if size > MAX_HISTORY_BYTES {
                    return Err(TOO_LARGE);
                }
                rows.push((key, text));
            }
            Ok(())
        })
        .await?;
        if rows.is_empty() {
            return Err(ClientError::Input(
                "No readable private text to transfer in this conversation.",
            ));
        }
        let plain = Zeroizing::new(serde_json::to_vec(&rows)?);
        if plain.len() + SIGNATURE_BYTES + 12 + 16 > MAX_HISTORY_BYTES {
            return Err(TOO_LARGE);
        }
        let mut key = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(&mut *key);
        let encrypted = seal(
            &key,
            self.store.origin().as_str(),
            &self.account.to_string(),
            DOMAIN,
            &conv.id.to_string(),
            &plain,
        )?;
        let signature = self.signing_key()?.sign(&signature_input(&encrypted));
        let mut file = signature.to_bytes().to_vec();
        file.extend(encrypted);
        self.verify_source(api, &file).await?;
        let mnemonic = Mnemonic::from_entropy(&*key).map_err(|_| INVALID)?;
        Ok(HistoryExport {
            file,
            words: Zeroizing::new(mnemonic.to_string()),
            count: rows.len(),
        })
    }

    pub(crate) async fn import_history(
        &self,
        api: &ApiClient,
        conv: &DmConversationSummary,
        file: &[u8],
        words: &str,
    ) -> Result<HistoryImport> {
        if file.len() > MAX_HISTORY_BYTES {
            return Err(TOO_LARGE);
        }
        let sealed = file.get(SIGNATURE_BYTES..).ok_or(INVALID)?;
        let plain = unseal(
            &*phrase_key(words)?,
            self.store.origin().as_str(),
            &self.account.to_string(),
            DOMAIN,
            &conv.id.to_string(),
            sealed,
        )
        .map_err(|_| INVALID)?;
        self.verify_source(api, file).await?;
        let rows: Vec<(String, Text)> = serde_json::from_slice(&plain).map_err(|_| INVALID)?;
        if rows.is_empty() || rows.len() > MAX_PAGES * 100 {
            return Err(INVALID);
        }
        let total = rows.len();
        let mut pending: HashMap<_, _> = rows.into_iter().collect();
        if pending.len() != total {
            return Err(INVALID);
        }
        let mut accepted = Vec::new();
        self.visit_history(api, conv, |mut row, key| {
            if let Some(text) = pending.remove(&key) {
                if text.row != row.id || text.sender != row.sender_id {
                    return Err(INVALID);
                }
                self.reveal(&mut row)?;
                if row.ciphertext_b64.is_some() {
                    accepted.push((key, text));
                }
                row.content.zeroize();
            }
            Ok(())
        })
        .await?;
        let inserted = self
            .store
            .insert_missing(&self.scope(), &bucket(conv.id), &accepted)?;
        Ok(HistoryImport {
            inserted,
            skipped: total - inserted,
        })
    }
}
