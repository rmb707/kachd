//! Stateless framing for the native UUID-group DM profile. This module cannot
//! access MLS state or authorize sending. The C ABI deliberately exposes none
//! of these helpers until protected message processing is integrated.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

const FRANK_DOMAIN: &[u8] = b"kachd/native/dm-frank/v1\0";
const HEADER_DOMAIN: &[u8] = b"kachd/dh/v1";
const PREFIX_BYTES: usize = 37;
const MAX_INNER: usize = 60 * 1024;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const BUCKETS: [usize; 9] = [256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536];
type HmacSha256 = Hmac<Sha256>;

/// A fixed error never contains body text, franking keys or decrypted bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidEnvelope;

macro_rules! kind {
    ($name:ident, $variant:ident, $tag:literal) => {
        #[derive(Clone, Copy, Serialize)]
        pub enum $name {
            #[serde(rename = $tag)]
            $variant,
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let value = String::deserialize(deserializer)?;
                if value == $tag {
                    Ok(Self::$variant)
                } else {
                    Err(serde::de::Error::custom("unsupported message type"))
                }
            }
        }
    };
}
kind!(TextKind, Text, "text");
kind!(EditKind, Edit, "edit");
kind!(DeleteKind, Delete, "delete");
kind!(ReactKind, React, "react");
/// The reactions both clients offer (the app's legacy DM set).
pub const REACTIONS: [&str; 6] = ["👍", "❤️", "😂", "🎉", "😢", "👀"];
/// Edits are accepted up to 15 minutes after the original (the app's rule).
pub const EDIT_WINDOW_MS: u64 = 15 * 60 * 1000;

/// Text-only stage of the profile. Additional message kinds need their own
/// validation before they can be enabled; unknown fields and duplicate keys fail.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Text {
    pub t: TextKind,
    pub id: String,
    pub ts: u64,
    pub body: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply: Option<String>,
    pub mentions: Vec<String>,
    /// Stage 7: encrypted files (design 7.1 `att`). Absent when there are
    /// none (a text without files keeps its Stage 4 bytes); never `[]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "attachments")]
    pub att: Vec<Attachment>,
}
impl Drop for Text {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}

/// Stage 7: the largest file a DM may carry (the app's attachment cap).
pub const MAX_ATTACHMENT_BYTES: u64 = 10 * 1024 * 1024;
/// At most this many files per message (design 7.1).
pub const MAX_ATTACHMENTS: usize = 10;
/// The file types a DM may carry. The server never sees them (it stores
/// `application/octet-stream`); receivers check this list, and render only
/// the image types inline, after checking the decrypted bytes.
pub const ATTACHMENT_TYPES: [&str; 14] = [
    "image/png", "image/jpeg", "image/gif", "image/webp", "application/pdf", "text/plain", "application/zip",
    "audio/mpeg", "audio/mp4", "audio/ogg", "audio/webm", "video/mp4", "video/webm", "application/octet-stream",
];
/// Stage 7: one encrypted file. The blob (`id`) is AES-256-GCM ciphertext
/// under `k` and nonce `n` of the file padded to its Padme length; `ch` is
/// the SHA-256 of that ciphertext and `ph` of the file itself (key
/// commitment). Only members of the MLS group ever see these fields.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attachment {
    pub id: String,
    pub k: String,
    pub n: String,
    pub ch: String,
    pub ph: String,
    pub size: u64,
    pub mime: String,
    pub name: String,
}
impl Drop for Attachment {
    fn drop(&mut self) {
        self.k.zeroize();
    }
}
fn attachments<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Attachment>, D::Error> {
    let v = Vec::<Attachment>::deserialize(d)?;
    if v.is_empty() {
        return Err(serde::de::Error::custom("empty attachment list"));
    }
    Ok(v)
}
fn fixed_b64(s: &str, n: usize) -> Result<(), InvalidEnvelope> {
    let raw = URL_SAFE_NO_PAD.decode(s).map_err(|_| InvalidEnvelope)?;
    if raw.len() != n || URL_SAFE_NO_PAD.encode(&raw) != s {
        return Err(InvalidEnvelope);
    }
    Ok(())
}
impl Attachment {
    fn validate(&self) -> Result<(), InvalidEnvelope> {
        uuid(&self.id, None)?;
        fixed_b64(&self.k, 32)?;
        fixed_b64(&self.n, 12)?;
        fixed_b64(&self.ch, 32)?;
        fixed_b64(&self.ph, 32)?;
        let units = self.name.encode_utf16().count();
        if self.size == 0
            || self.size > MAX_ATTACHMENT_BYTES
            || !ATTACHMENT_TYPES.contains(&self.mime.as_str())
            || units == 0
            || units > 255
            || self.name == "."
            || self.name == ".."
            || self.name.chars().any(|c| c < ' ' || c == '\u{7f}' || c == '/' || c == '\\')
        {
            return Err(InvalidEnvelope);
        }
        Ok(())
    }
}
/// Padme (Nikitin et al., 2019): at most about 12% overhead, and the padded
/// length reveals O(log log n) bits of the size. Shared by both clients.
pub fn padme(len: u64) -> u64 {
    if len < 2 {
        return len;
    }
    let e = len.ilog2();
    let s = e.ilog2() + 1;
    let mask = (1u64 << (e - s)) - 1;
    (len + mask) & !mask
}
impl Text {
    fn validate(&self) -> Result<(), InvalidEnvelope> {
        uuid(&self.id, Some(7))?;
        if let Some(reply) = &self.reply {
            uuid(reply, Some(7))?;
        }
        // Stage 7: a message with files may have no caption.
        if self.ts == 0
            || self.ts > MAX_SAFE_INTEGER
            || (self.body.is_empty() && self.att.is_empty())
            || self.body.encode_utf16().count() > 4000
            || self.mentions.len() > 32
            || self.att.len() > MAX_ATTACHMENTS
        {
            return Err(InvalidEnvelope);
        }
        for (i, a) in self.att.iter().enumerate() {
            a.validate()?;
            if self.att[..i].iter().any(|b| b.id == a.id) {
                return Err(InvalidEnvelope);
            }
        }
        let mut previous = None;
        for mention in &self.mentions {
            uuid(mention, None)?;
            if previous.is_some_and(|p| p >= mention) {
                return Err(InvalidEnvelope);
            }
            previous = Some(mention);
        }
        Ok(())
    }
    /// Exact bytes committed by franking; no parse/re-serialization by a DS.
    pub fn canonical_json(&self) -> Result<Zeroizing<Vec<u8>>, InvalidEnvelope> {
        self.validate()?;
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(|_| InvalidEnvelope)?);
        if bytes.len() > MAX_INNER {
            return Err(InvalidEnvelope);
        }
        Ok(bytes)
    }
}

/// Stage 6: replaces the body of the author's own earlier text.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edit {
    pub t: EditKind,
    pub id: String,
    pub ts: u64,
    pub target: String,
    pub body: String,
}
impl Drop for Edit {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}
/// Stage 6: removes the author's own earlier text on every member device.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delete {
    pub t: DeleteKind,
    pub id: String,
    pub ts: u64,
    pub target: String,
}
/// Stage 6: turns one reaction of the sender's account on or off.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct React {
    pub t: ReactKind,
    pub id: String,
    pub ts: u64,
    pub target: String,
    pub emoji: String,
    pub on: bool,
}
/// One application message of the DM profile: a text, or (Stage 6) an
/// edit, delete or reaction of an earlier text. Each kind has its own
/// strict schema; the `t` field selects it.
#[derive(Clone, Serialize)]
#[serde(untagged)]
pub enum Inner {
    Text(Text),
    Edit(Edit),
    Delete(Delete),
    React(React),
}
impl<'de> Deserialize<'de> for Inner {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Peek {
            t: String,
        }
        let raw = Box::<serde_json::value::RawValue>::deserialize(deserializer)?;
        let peek: Peek = serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?;
        let e = serde::de::Error::custom;
        Ok(match peek.t.as_str() {
            "text" => Inner::Text(serde_json::from_str(raw.get()).map_err(e)?),
            "edit" => Inner::Edit(serde_json::from_str(raw.get()).map_err(e)?),
            "delete" => Inner::Delete(serde_json::from_str(raw.get()).map_err(e)?),
            "react" => Inner::React(serde_json::from_str(raw.get()).map_err(e)?),
            _ => return Err(serde::de::Error::custom("unsupported message type")),
        })
    }
}
impl From<Text> for Inner {
    fn from(t: Text) -> Self {
        Inner::Text(t)
    }
}
impl Inner {
    pub fn id(&self) -> &str {
        match self {
            Inner::Text(x) => &x.id,
            Inner::Edit(x) => &x.id,
            Inner::Delete(x) => &x.id,
            Inner::React(x) => &x.id,
        }
    }
    pub fn ts(&self) -> u64 {
        match self {
            Inner::Text(x) => x.ts,
            Inner::Edit(x) => x.ts,
            Inner::Delete(x) => x.ts,
            Inner::React(x) => x.ts,
        }
    }
    /// The earlier text an edit, delete or reaction refers to.
    pub fn target(&self) -> Option<&str> {
        match self {
            Inner::Text(_) => None,
            Inner::Edit(x) => Some(&x.target),
            Inner::Delete(x) => Some(&x.target),
            Inner::React(x) => Some(&x.target),
        }
    }
    pub fn as_text(&self) -> Option<&Text> {
        match self {
            Inner::Text(t) => Some(t),
            _ => None,
        }
    }
    pub fn mentions(&self) -> &[String] {
        self.as_text().map(|t| t.mentions.as_slice()).unwrap_or(&[])
    }
    pub fn reply(&self) -> Option<&str> {
        self.as_text().and_then(|t| t.reply.as_deref())
    }
    /// Only a new text notifies (design 7.2); receivers enforce it.
    pub fn notify(&self) -> bool {
        matches!(self, Inner::Text(_))
    }
    /// A delete names its target in the AAD-bound header, so the DS can drop
    /// the target's ciphertext (it checks the author itself).
    pub fn purge(&self) -> Option<&str> {
        match self {
            Inner::Delete(d) => Some(&d.target),
            _ => None,
        }
    }
    fn validate(&self) -> Result<(), InvalidEnvelope> {
        let common = |id: &str, ts: u64, target: &str| -> Result<(), InvalidEnvelope> {
            uuid(id, Some(7))?;
            uuid(target, Some(7))?;
            if ts == 0 || ts > MAX_SAFE_INTEGER || id == target {
                return Err(InvalidEnvelope);
            }
            Ok(())
        };
        match self {
            Inner::Text(t) => t.validate(),
            Inner::Edit(e) => {
                common(&e.id, e.ts, &e.target)?;
                if e.body.is_empty() || e.body.encode_utf16().count() > 4000 {
                    return Err(InvalidEnvelope);
                }
                Ok(())
            }
            Inner::Delete(d) => common(&d.id, d.ts, &d.target),
            Inner::React(r) => {
                common(&r.id, r.ts, &r.target)?;
                if !REACTIONS.contains(&r.emoji.as_str()) {
                    return Err(InvalidEnvelope);
                }
                Ok(())
            }
        }
    }
    /// Exact bytes committed by franking; no parse/re-serialization by a DS.
    pub fn canonical_json(&self) -> Result<Zeroizing<Vec<u8>>, InvalidEnvelope> {
        self.validate()?;
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(|_| InvalidEnvelope)?);
        if bytes.len() > MAX_INNER {
            return Err(InvalidEnvelope);
        }
        Ok(bytes)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    v: u8,
    epoch: u64,
    kind: String,
    notify: bool,
    frank: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    purge: Option<String>,
}

/// No Debug/Serialize: plaintext contains a per-message franking key. The MLS
/// caller must discard it after encryption and persist before releasing output.
pub struct Prepared {
    pub header: Vec<u8>,
    pub aad: Vec<u8>,
    pub plaintext: Zeroizing<Vec<u8>>,
}

/// A validated plaintext value, not an MLS sender identity or durable receipt.
/// Keys remain internal; report disclosure requires a separate explicit API.
pub struct Validated {
    pub text: Inner,
    inner_json: Zeroizing<Vec<u8>>,
    _franking_key: Zeroizing<[u8; 32]>,
}
impl Validated {
    pub fn canonical_json(&self) -> &[u8] {
        &self.inner_json
    }
}

pub(crate) fn message_id(text: &str) -> Result<[u8; 16], InvalidEnvelope> {
    uuid(text, Some(7))
}
fn uuid(text: &str, version: Option<u8>) -> Result<[u8; 16], InvalidEnvelope> {
    let bytes = text.as_bytes();
    if bytes.len() != 36 {
        return Err(InvalidEnvelope);
    }
    let mut digits = [0u8; 32];
    let mut n = 0;
    for (i, &c) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if c != b'-' {
                return Err(InvalidEnvelope);
            }
        } else {
            digits[n] = c;
            n += 1;
        }
    }
    let hex = std::str::from_utf8(&digits).map_err(|_| InvalidEnvelope)?;
    let raw = crate::codec::fixed_hex::<16>(hex).map_err(|_| InvalidEnvelope)?;
    let actual = raw[6] >> 4;
    if raw[8] & 0xc0 != 0x80
        || match version {
            Some(v) => actual != v,
            None => !(1..=5).contains(&actual),
        }
    {
        return Err(InvalidEnvelope);
    }

    Ok(raw)
}
fn commitment(key: &[u8; 32], group: &[u8; 16], sender: &[u8; 16], inner: &[u8]) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(key).expect("fixed HMAC key length");
    mac.update(FRANK_DOMAIN);
    mac.update(group);
    mac.update(sender);
    mac.update(&(inner.len() as u32).to_be_bytes());
    mac.update(inner);
    mac
}
pub(crate) fn aad(header: &[u8]) -> Vec<u8> {
    let mut bytes = HEADER_DOMAIN.to_vec();
    bytes.extend_from_slice(&Sha256::digest(header));
    bytes
}
pub(crate) fn prepare_with_key(
    group: &[u8; 16],
    sender: &str,
    epoch: u64,
    text: &Inner,
    key: Zeroizing<[u8; 32]>,
) -> Result<Prepared, InvalidEnvelope> {
    let sender = uuid(sender, None)?;
    if epoch == 0 || epoch > MAX_SAFE_INTEGER {
        return Err(InvalidEnvelope);
    }
    let inner = text.canonical_json()?;
    let size = PREFIX_BYTES
        .checked_add(inner.len())
        .ok_or(InvalidEnvelope)?;
    let padded = *BUCKETS
        .iter()
        .find(|b| **b >= size)
        .ok_or(InvalidEnvelope)?;
    let frank = URL_SAFE_NO_PAD.encode(
        commitment(&key, group, &sender, &inner)
            .finalize()
            .into_bytes(),
    );
    let header = serde_json::to_vec(&Header {
        v: 2,
        epoch,
        kind: "app".into(),
        notify: text.notify(),
        frank,
        purge: text.purge().map(str::to_owned),
    })
    .map_err(|_| InvalidEnvelope)?;
    let mut plaintext = Zeroizing::new(vec![0; padded]);
    plaintext[0] = 2;
    plaintext[1..33].copy_from_slice(key.as_ref());
    plaintext[33..37].copy_from_slice(&(inner.len() as u32).to_be_bytes());
    plaintext[37..size].copy_from_slice(&inner);
    Ok(Prepared {
        aad: aad(&header),
        header,
        plaintext,
    })
}
/// Fresh OS randomness for every new message; idempotent replay must return a
/// retained ciphertext rather than call this helper a second time.
pub fn prepare<T: Clone + Into<Inner>>(
    group: &[u8; 16],
    sender: &str,
    epoch: u64,
    text: &T,
) -> Result<Prepared, InvalidEnvelope> {
    let text: Inner = text.clone().into();
    let text = &text;
    let mut key = Zeroizing::new([0; 32]);
    getrandom::getrandom(key.as_mut()).map_err(|_| InvalidEnvelope)?;
    prepare_with_key(group, sender, epoch, text, key)
}

/// Called only after MLS authenticated the sender, group, epoch and AAD. This
/// still does not prove ordering/durability, or grant first use/send authority.
/// Invalid plaintext is consumed and zeroized; no partially parsed body escapes.
pub fn validate(
    group: &[u8; 16],
    sender: &str,
    epoch: u64,
    header: &[u8],
    authenticated_aad: &[u8],
    plaintext: Zeroizing<Vec<u8>>,
) -> Result<Validated, InvalidEnvelope> {
    let sender = uuid(sender, None)?;
    if header.len() > 512
        || epoch == 0
        || epoch > MAX_SAFE_INTEGER
        || aad(header) != authenticated_aad
        || !BUCKETS.contains(&plaintext.len())
        || plaintext[0] != 2
    {
        return Err(InvalidEnvelope);
    }
    let parsed: Header = serde_json::from_slice(header).map_err(|_| InvalidEnvelope)?;
    if parsed.v != 2
        || parsed.epoch != epoch
        || parsed.kind != "app"
        || serde_json::to_vec(&parsed).map_err(|_| InvalidEnvelope)? != header
    {
        return Err(InvalidEnvelope);
    }
    let frank = URL_SAFE_NO_PAD
        .decode(&parsed.frank)
        .map_err(|_| InvalidEnvelope)?;
    if frank.len() != 32 || URL_SAFE_NO_PAD.encode(&frank) != parsed.frank {
        return Err(InvalidEnvelope);
    }
    let length =
        u32::from_be_bytes(plaintext[33..37].try_into().map_err(|_| InvalidEnvelope)?) as usize;
    let end = PREFIX_BYTES.checked_add(length).ok_or(InvalidEnvelope)?;
    if length > MAX_INNER
        || end > plaintext.len()
        || BUCKETS.iter().find(|b| **b >= end).copied() != Some(plaintext.len())
        || plaintext[end..].iter().any(|b| *b != 0)
    {
        return Err(InvalidEnvelope);
    }
    let key = Zeroizing::new(plaintext[1..33].try_into().map_err(|_| InvalidEnvelope)?);
    let inner = Zeroizing::new(plaintext[PREFIX_BYTES..end].to_vec());
    commitment(&key, group, &sender, &inner)
        .verify_slice(&frank)
        .map_err(|_| InvalidEnvelope)?;
    let text: Inner = serde_json::from_slice(&inner).map_err(|_| InvalidEnvelope)?;
    if text.canonical_json()?.as_slice() != inner.as_slice()
        || parsed.notify != text.notify()
        || parsed.purge.as_deref() != text.purge()
    {
        return Err(InvalidEnvelope);
    }
    Ok(Validated {
        text,
        inner_json: inner,
        _franking_key: key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const SENDER: &str = "10000000-0000-4000-8000-000000000001";
    fn text() -> Text {
        Text {
            t: TextKind::Text,
            id: "019a2b3c-4d5e-7000-8000-000000000001".into(),
            ts: 1760000000000,
            body: "hello 🌊".into(),
            reply: None,
            mentions: vec![],
            att: vec![],
        }
    }
    fn fixed() -> Prepared {
        prepare_with_key(&[7; 16], SENDER, 1, &text().into(), Zeroizing::new([9; 32])).unwrap()
    }
    #[test]
    fn node_crypto_golden_vector_matches_exact_bytes_and_recovers_text() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/native-dm-envelope-v2.json"))
                .unwrap();
        let p = fixed();
        assert!(URL_SAFE_NO_PAD.encode(&p.header) == v["header"]);
        assert!(URL_SAFE_NO_PAD.encode(&p.aad) == v["aad"]);
        assert!(URL_SAFE_NO_PAD.encode(p.plaintext.as_slice()) == v["plaintext"]);
        let got = validate(&[7; 16], SENDER, 1, &p.header, &p.aad, p.plaintext).unwrap();
        assert!(got.text.as_text().unwrap().body == text().body);
        assert!(got.canonical_json() == text().canonical_json().unwrap().as_slice());
    }
    #[test]
    fn context_header_key_content_and_padding_substitution_never_release_text() {
        for change in 0..12 {
            let mut p = fixed();
            let mut group = [7; 16];
            let mut sender = SENDER;
            let mut epoch = 1;
            match change {
                0 => group[0] ^= 1,
                1 => sender = "10000000-0000-4000-8000-000000000002",
                2 => epoch = 2,
                3 => p.header[0] ^= 1,
                4 => p.aad[0] ^= 1,
                5 => p.plaintext[0] = 1,
                6 => p.plaintext[1] ^= 1,
                7 => p.plaintext[37] ^= 1,
                8 => p.plaintext[255] = 1,
                9 => p.plaintext[33..37].copy_from_slice(&u32::MAX.to_be_bytes()),
                10 => p.plaintext.truncate(128),
                11 => p.plaintext.resize(512, 0),
                _ => unreachable!(),
            }
            assert!(validate(&group, sender, epoch, &p.header, &p.aad, p.plaintext).is_err());
        }
    }
    #[test]
    fn canonical_header_notify_and_schema_are_required_even_with_matching_aad() {
        for change in 0..7 {
            let p = fixed();
            let mut h: Header = serde_json::from_slice(&p.header).unwrap();
            match change {
                0 => h.notify = false,
                1 => h.epoch = 2,
                2 => h.v = 1,
                3 => h.kind = "commit".into(),
                5 => h.frank = "bad".into(),
                _ => {}
            }
            let mut header = serde_json::to_vec(&h).unwrap();
            if change == 4 {
                header.pop();
                header.extend_from_slice(b",\"extra\":true}");
            }
            if change == 6 {
                header.insert(1, b' ');
            }
            let a = aad(&header);
            assert!(validate(&[7; 16], SENDER, 1, &header, &a, p.plaintext).is_err());
        }
    }
    #[test]
    fn text_bounds_ids_and_mentions_are_checked_before_encryption() {
        for change in 0..9 {
            let mut t = text();
            match change {
                0 => t.id = SENDER.into(),
                1 => t.ts = 0,
                2 => t.ts = MAX_SAFE_INTEGER + 1,
                3 => t.body.clear(),
                4 => t.body = "x".repeat(4001),
                5 => t.body = "🌊".repeat(2001),
                6 => t.reply = Some(SENDER.into()),
                7 => t.mentions = vec![SENDER.into(), SENDER.into()],
                8 => t.mentions = vec!["bad".into()],
                _ => unreachable!(),
            }
            assert!(prepare(&[7; 16], SENDER, 1, &t).is_err());
        }
        let mut t = text();
        t.body = "🌊".repeat(2000);
        assert!(prepare(&[7; 16], SENDER, 1, &t).is_ok());
    }
    #[test]
    fn fresh_keys_produce_distinct_commitments_and_canonical_padding_buckets() {
        let a = prepare(&[7; 16], SENDER, 1, &text()).unwrap();
        let b = prepare(&[7; 16], SENDER, 1, &text()).unwrap();
        assert!(a.header != b.header);
        assert!(a.plaintext[1..33] != b.plaintext[1..33]);
        for n in [1, 100, 200, 400, 1000, 2000, 4000] {
            let mut t = text();
            t.body = "x".repeat(n);
            let p = prepare(&[7; 16], SENDER, 1, &t).unwrap();
            assert!(BUCKETS.contains(&p.plaintext.len()));
            assert!(validate(&[7; 16], SENDER, 1, &p.header, &p.aad, p.plaintext).is_ok());
        }
    }
    #[test]
    fn duplicate_unknown_noncanonical_and_unsupported_inner_fields_fail() {
        for raw in [
            r#"{"t":"text","id":"019a2b3c-4d5e-7000-8000-000000000001","ts":1760000000000,"body":"hello","body":"other","mentions":[]}"#,
            r#"{"t":"delete","id":"019a2b3c-4d5e-7000-8000-000000000001","ts":1760000000000,"body":"hello","mentions":[]}"#,
            r#"{"t":"text","id":"019a2b3c-4d5e-7000-8000-000000000001","ts":1760000000000,"body":"hello","att":[],"mentions":[]}"#,
        ] {
            assert!(serde_json::from_str::<Text>(raw).is_err());
        }
        let t = text();
        let canonical = t.canonical_json().unwrap();
        let mut altered = canonical.to_vec();
        altered.insert(1, b' ');
        let mut p = fixed();
        let key = Zeroizing::new([9; 32]);
        let frank = URL_SAFE_NO_PAD.encode(
            commitment(&key, &[7; 16], &uuid(SENDER, None).unwrap(), &altered)
                .finalize()
                .into_bytes(),
        );
        p.header = serde_json::to_vec(&Header {
            v: 2,
            epoch: 1,
            kind: "app".into(),
            notify: true,
            frank,
            purge: None,
        })
        .unwrap();
        p.aad = aad(&p.header);
        p.plaintext.fill(0);
        p.plaintext[0] = 2;
        p.plaintext[1..33].copy_from_slice(key.as_ref());
        p.plaintext[33..37].copy_from_slice(&(altered.len() as u32).to_be_bytes());
        p.plaintext[37..37 + altered.len()].copy_from_slice(&altered);
        assert!(validate(&[7; 16], SENDER, 1, &p.header, &p.aad, p.plaintext).is_err());
    }
    const TARGET: &str = "019a2b3c-4d5e-7000-8000-000000000002";
    fn action(kind: u8) -> Inner {
        let id = "019a2b3c-4d5e-7000-8000-000000000003".to_string();
        match kind {
            0 => Inner::Edit(Edit { t: EditKind::Edit, id, ts: 1760000000001, target: TARGET.into(), body: "fixed".into() }),
            1 => Inner::Delete(Delete { t: DeleteKind::Delete, id, ts: 1760000000001, target: TARGET.into() }),
            _ => Inner::React(React { t: ReactKind::React, id, ts: 1760000000001, target: TARGET.into(), emoji: REACTIONS[1].into(), on: true }),
        }
    }
    #[test]
    fn stage6_actions_roundtrip_with_notify_false_and_delete_purge_header() {
        for kind in 0..3 {
            let p = prepare(&[7; 16], SENDER, 1, &action(kind)).unwrap();
            let h: Header = serde_json::from_slice(&p.header).unwrap();
            assert!(!h.notify);
            assert!(h.purge.as_deref() == (kind == 1).then_some(TARGET));
            let got = validate(&[7; 16], SENDER, 1, &p.header, &p.aad, p.plaintext).unwrap();
            assert!(got.text.target() == Some(TARGET));
        }
        // A text keeps the Stage 4 header byte for byte (no purge field).
        let t = fixed();
        assert!(!String::from_utf8(t.header).unwrap().contains("purge"));
    }
    #[test]
    fn stage6_header_must_match_the_inner_kind() {
        for kind in 0..3 {
            for change in 0..3 {
                let p = prepare(&[7; 16], SENDER, 1, &action(kind)).unwrap();
                let mut h: Header = serde_json::from_slice(&p.header).unwrap();
                match change {
                    0 => h.notify = true,
                    1 => h.purge = Some(SENDER.into()),
                    _ => h.purge = if h.purge.is_some() { None } else { Some(TARGET.into()) },
                }
                let header = serde_json::to_vec(&h).unwrap();
                let a = aad(&header);
                assert!(validate(&[7; 16], SENDER, 1, &header, &a, p.plaintext).is_err());
            }
        }
    }
    #[test]
    fn stage6_action_schemas_are_strict() {
        let mut e = action(0);
        if let Inner::Edit(x) = &mut e { x.body.clear(); }
        assert!(prepare(&[7; 16], SENDER, 1, &e).is_err());
        let mut r = action(2);
        if let Inner::React(x) = &mut r { x.emoji = "😀".into(); }
        assert!(prepare(&[7; 16], SENDER, 1, &r).is_err());
        let mut d = action(1);
        if let Inner::Delete(x) = &mut d { x.target = x.id.clone(); }
        assert!(prepare(&[7; 16], SENDER, 1, &d).is_err());
        for raw in [
            r#"{"t":"edit","id":"019a2b3c-4d5e-7000-8000-000000000003","ts":1,"target":"019a2b3c-4d5e-7000-8000-000000000002","body":"x","mentions":[]}"#,
            r#"{"t":"delete","id":"019a2b3c-4d5e-7000-8000-000000000003","ts":1,"target":"019a2b3c-4d5e-7000-8000-000000000002","body":"x"}"#,
            r#"{"t":"react","id":"019a2b3c-4d5e-7000-8000-000000000003","ts":1,"target":"019a2b3c-4d5e-7000-8000-000000000002","emoji":"x"}"#,
            r#"{"t":"pin","id":"019a2b3c-4d5e-7000-8000-000000000003","ts":1}"#,
        ] {
            assert!(serde_json::from_str::<Inner>(raw).is_err());
        }
    }
    fn file() -> Attachment {
        Attachment {
            id: "30000000-0000-4000-8000-000000000009".into(),
            k: URL_SAFE_NO_PAD.encode([1u8; 32]),
            n: URL_SAFE_NO_PAD.encode([2u8; 12]),
            ch: URL_SAFE_NO_PAD.encode([3u8; 32]),
            ph: URL_SAFE_NO_PAD.encode([4u8; 32]),
            size: 1234,
            mime: "image/png".into(),
            name: "photo.png".into(),
        }
    }
    #[test]
    fn stage7_files_roundtrip_with_or_without_a_caption_and_texts_keep_their_bytes() {
        let mut t = text();
        t.att = vec![file()];
        let p = prepare(&[7; 16], SENDER, 1, &t).unwrap();
        let got = validate(&[7; 16], SENDER, 1, &p.header, &p.aad, p.plaintext).unwrap();
        let back = got.text.as_text().unwrap();
        assert!(back.att.len() == 1 && back.att[0].k == file().k && back.att[0].name == "photo.png");
        assert!(got.text.notify());
        t.body.clear();
        assert!(prepare(&[7; 16], SENDER, 1, &t).is_ok(), "a file needs no caption");
        // No files: the Stage 4 bytes, with no `att` key at all.
        assert!(!String::from_utf8(text().canonical_json().unwrap().to_vec()).unwrap().contains("att"));
    }
    #[test]
    fn stage7_file_fields_are_strict() {
        let many = |n: usize| -> Vec<Attachment> {
            (0..n).map(|i| { let mut f = file(); f.id = format!("30000000-0000-4000-8000-0000000000{i:02}"); f }).collect()
        };
        for change in 0..16 {
            let mut t = text();
            let mut a = file();
            match change {
                0 => a.id = "bad".into(),
                1 => a.k = URL_SAFE_NO_PAD.encode([1u8; 31]),
                2 => a.n = URL_SAFE_NO_PAD.encode([2u8; 16]),
                3 => a.ch = "not base64!".into(),
                4 => a.ph = URL_SAFE_NO_PAD.encode([4u8; 33]),
                5 => a.size = 0,
                6 => a.size = MAX_ATTACHMENT_BYTES + 1,
                7 => a.mime = "text/html".into(),
                8 => a.name = String::new(),
                9 => a.name = "a/b.png".into(),
                10 => a.name = "a\\b.png".into(),
                11 => a.name = "x\u{0}y".into(),
                12 => a.name = "..".into(),
                13 => a.name = "x".repeat(256),
                14 => t.att = vec![file(), file()],
                _ => t.att = many(11),
            }
            if t.att.is_empty() {
                t.att = vec![a];
            }
            assert!(prepare(&[7; 16], SENDER, 1, &t).is_err(), "change {change}");
        }
        let mut t = text();
        t.att = many(10);
        assert!(prepare(&[7; 16], SENDER, 1, &t).is_ok(), "ten files fit");
        for raw in [
            r#"{"t":"text","id":"019a2b3c-4d5e-7000-8000-000000000001","ts":1760000000000,"body":"","mentions":[]}"#,
            r#"{"t":"text","id":"019a2b3c-4d5e-7000-8000-000000000001","ts":1760000000000,"body":"x","mentions":[],"att":[]}"#,
            r#"{"t":"text","id":"019a2b3c-4d5e-7000-8000-000000000001","ts":1760000000000,"body":"x","mentions":[],"att":[{"id":"30000000-0000-4000-8000-000000000009","k":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","n":"AgICAgICAgICAgIC","ch":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM","ph":"BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ","size":1,"mime":"image/png","name":"a","w":1}]}"#,
        ] {
            let ok = serde_json::from_str::<Inner>(raw).ok().and_then(|i| i.canonical_json().ok());
            assert!(ok.is_none(), "{raw}");
        }
    }
    #[test]
    fn real_openmls_roundtrip_authenticates_profile_header_and_recovers_franked_text() {
        use kachd_secure_core_spike::roster::KachdRosterV1;
        use kachd_secure_core_spike::{Engine, Processed, WirePolicy};
        const PEER: &str = "10000000-0000-4000-8000-000000000002";
        let mut a = Engine::new(WirePolicy::PureCiphertext);
        let mut b = Engine::new(WirePolicy::PureCiphertext);
        a.create_identity(
            format!("kachd/v1/{SENDER}/20000000-0000-4000-8000-000000000001").as_bytes(),
        )
        .unwrap();
        b.create_identity(
            format!("kachd/v1/{PEER}/20000000-0000-4000-8000-000000000002").as_bytes(),
        )
        .unwrap();
        let kp =
            crate::codec::hex_nonempty(&b.key_packages(1, false).unwrap().0[0], 16384).unwrap();
        let gid = [7; 16];
        let roster = KachdRosterV1::try_from(
            &crate::dm_group::roster("30000000-0000-4000-8000-000000000001", SENDER, PEER).unwrap(),
        )
        .unwrap()
        .encode()
        .unwrap();
        a.create_group(&gid, &roster).unwrap();
        let (commit, _) = a
            .commit(&gid, &[kp], &[], None, b"test-genesis", false)
            .unwrap();
        a.merge_pending(&gid).unwrap();
        b.join_welcome(&crate::codec::hex_nonempty(&commit.welcome.unwrap(), 1048576).unwrap())
            .unwrap();
        let p = prepare(&gid, SENDER, 1, &text()).unwrap();
        let (wire, _) = a.encrypt(&gid, &p.plaintext, &p.aad).unwrap();
        let (processed, _) = b.process_checked(
            &gid,
            &crate::codec::hex_nonempty(&wire, 1048576).unwrap(),
            &p.aad,
        );
        let Processed::App {
            plaintext,
            epoch,
            aad: actual_aad,
            ..
        } = processed.unwrap()
        else {
            panic!("not application")
        };
        let plaintext = Zeroizing::new(plaintext);
        let decoded = Zeroizing::new(crate::codec::hex_nonempty(&plaintext, 65536).unwrap());
        assert!(epoch == 1);
        assert!(crate::codec::hex_nonempty(&actual_aad, 512).unwrap() == p.aad);
        let recovered = validate(&gid, SENDER, epoch, &p.header, &p.aad, decoded).unwrap();
        assert!(recovered.text.as_text().unwrap().body == text().body);
    }
}
