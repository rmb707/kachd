use super::*;
use kachd_protocol::secure::SecureConversationRef;

#[derive(Serialize, Deserialize)]
pub(super) struct PendingAdmission {
    fingerprint: String,
    request: MlsGroupEnvelopeRequest,
}

impl GroupRecord {
    pub(super) fn entry(&self, conversation: Uuid) -> Result<(String, String, Value)> {
        Ok((
            GROUPS.to_owned(),
            conversation.to_string(),
            serde_json::to_value(self)?,
        ))
    }
}

fn fingerprint(identity: &str, signing: &[u8], mls: &[u8]) -> Result<String> {
    if signing.len() != 32 || mls.len() != 32 {
        return Err(ClientError::Protocol("Invalid device public keys"));
    }
    Ok(hex(&Sha256::new()
        .chain_update(b"kachd/v1/device-admission\0")
        .chain_update(identity.as_bytes())
        .chain_update(signing)
        .chain_update(mls)
        .finalize()))
}

impl MlsManager {
    /// Display on the joining device alongside `device_id`. Compare over a
    /// trusted channel, not against a value supplied by the delivery service.
    pub fn device_fingerprint(&self) -> Result<String> {
        if !self.is_enrolled() {
            return Err(ClientError::Input("Enroll this device first"));
        }
        let signing = self.signing_key()?.verifying_key();
        self.with_engine(|engine| {
            let key = engine
                .signature_public_key()
                .ok_or(ClientError::Protocol("Missing MLS key"))?;
            fingerprint(&self.identity(), signing.as_bytes(), &key)
        })
    }

    /// Explicit approval for one existing group only. Retry with the same
    /// device and fingerprint after interruption; already admitted is success.
    pub async fn admit_device(
        &self,
        api: &ApiClient,
        conversation: &DmConversationSummary,
        target: Uuid,
        approved_fingerprint: &str,
    ) -> Result<()> {
        let _network = self.network.lock().await;
        self.check_origin(api)?;
        if target == self.device || target.is_nil() || conversation.encryption_mode != "openmls-v1"
        {
            return Err(ClientError::Input(
                "Choose another device and an existing encrypted conversation",
            ));
        }
        self.ensure_bound(api).await?;
        let conversation_id = conversation.id;
        let group = self
            .group(conversation_id)?
            .ok_or(ClientError::Input("Join the conversation first"))?
            .group_id;
        if conversation.mls_group_id.as_deref() != Some(&group.to_string()) {
            return Err(ClientError::StateConflict);
        }
        let secure = api.secure();
        let list = secure.device_list().await?;
        let local_id = self.device.to_string();
        let local_signing = STANDARD.encode(self.signing_key()?.verifying_key().as_bytes());
        let local_key = self.with_engine(|engine| Ok(engine.signature_public_key()))?;
        if list.user_id != self.account
            || local_key.is_none()
            || !list.devices.iter().any(|device| {
                device.device_id == local_id
                    && device.signing_public_key_b64 == local_signing
                    && mls_key(device, self.account) == local_key
            })
        {
            return Err(ClientError::Input(
                "This device is no longer active on this account",
            ));
        }
        let target_id = target.to_string();
        let identity = format!("kachd/v1/{}/{target}", self.account);
        let device = list
            .devices
            .iter()
            .find(|device| device.device_id == target_id)
            .ok_or(ClientError::Input("Device is not on this account"))?;
        let key =
            mls_key(device, self.account).ok_or(ClientError::Input("Device is not active"))?;
        if fingerprint(&identity, &decode(&device.signing_public_key_b64)?, &key)?
            != approved_fingerprint
        {
            return Err(ClientError::Input("Device fingerprint does not match"));
        }
        self.sync_locked(api, conversation, group).await?;
        let mut record = self
            .group(conversation_id)?
            .ok_or(ClientError::StateConflict)?;
        let current = secure
            .resolve_dm_group(&SecureConversationRef { conversation_id })
            .await?;
        if record.group_id != group
            || current.conversation_id != conversation_id
            || current.mls_group_id != group.to_string()
        {
            return Err(ClientError::StateConflict);
        }
        let users = conversation
            .participants
            .iter()
            .map(|user| user.user_id)
            .collect::<BTreeSet<_>>();
        let expected = roster(conversation, &users)?;
        let admitted = |engine: &mut Engine| -> Result<bool> {
            let gid = group.as_bytes();
            let actual = engine
                .roster(gid)
                .map_err(native_error)?
                .ok_or(ClientError::Protocol("Missing MLS roster"))?;
            let members = engine.member_bindings(gid).map_err(native_error)?;
            let own = engine.own_leaf(gid).map_err(native_error)?;
            if !users.contains(&self.account)
                || !engine.is_active(gid).map_err(native_error)?
                || KachdRosterV1::try_from(&actual)
                    .and_then(|value| value.encode())
                    .map_err(native_error)?
                    != expected
                || !members.iter().any(|(index, id, signature)| {
                    *index == own
                        && id.as_slice() == self.identity().as_bytes()
                        && local_key.as_ref() == Some(signature)
                })
            {
                return Err(ClientError::Protocol(
                    "Local MLS membership does not match this conversation",
                ));
            }
            let mut found = false;
            for (_, id, signature) in members {
                if id == identity.as_bytes() {
                    if found || signature != key {
                        return Err(ClientError::Protocol("Conflicting MLS device identity"));
                    }
                    found = true;
                }
            }
            Ok(found)
        };
        let epoch =
            self.with_engine(|engine| engine.epoch(group.as_bytes()).map_err(native_error))? as i64;
        if epoch != current.epoch {
            return Err(ClientError::StateConflict);
        }
        if self.with_engine(admitted)? {
            return Ok(());
        }
        let first_attempt = record.admission.is_none();
        if let Some(pending) = &record.admission {
            if pending.fingerprint != approved_fingerprint || pending.request.epoch != epoch {
                return Err(ClientError::Input(
                    "Finish the previous device admission first",
                ));
            }
        } else {
            let reservation = secure
                .reserve_key_packages(&ReserveKeyPackagesRequest {
                    target_device_id: Some(target),
                    target_user_ids: vec![self.account],
                    reservation_key: format!("admit:{}", Uuid::new_v4()),
                })
                .await?;
            let reserved = reservation
                .reservations
                .iter()
                .find(|item| item.target_device_id == target_id)
                .ok_or(ClientError::Input(
                    "No key package available for this device",
                ))?;
            let package = &reserved.key_package;
            if reserved.target_user_id != self.account
                || package.user_id != self.account
                || package.device_id != target_id
            {
                return Err(ClientError::Protocol(
                    "Key package reservation does not match device",
                ));
            }
            let bytes = decode(&package.key_package_b64)?;
            self.with_engine(|engine| {
                let binding = engine.key_package_binding(&bytes).map_err(native_error)?;
                if binding.identity != identity.as_bytes() || binding.signature_key != key {
                    return Err(ClientError::Protocol(
                        "Key package is not bound to the approved device",
                    ));
                }
                let (out, _) = engine
                    .commit(group.as_bytes(), &[bytes], &[], None, &[], false)
                    .map_err(native_error)?;
                let welcome = out
                    .welcome
                    .ok_or(ClientError::Protocol("Missing MLS Welcome"))?;
                record.admission = Some(PendingAdmission {
                    fingerprint: approved_fingerprint.to_owned(),
                    request: MlsGroupEnvelopeRequest {
                        conversation_id,
                        mls_group_id: group.to_string(),
                        epoch,
                        sender_device_id: self.device.to_string(),
                        kind: "commit".into(),
                        payload_b64: STANDARD
                            .encode(mls_hex::decode(&out.commit).map_err(native_error)?),
                        client_nonce: Some(format!("admit:{}", Uuid::new_v4())),
                        welcome_targets: Some(vec![MlsWelcomeTarget {
                            recipient_user_id: self.account,
                            recipient_device_id: target_id,
                            welcome_b64: STANDARD
                                .encode(mls_hex::decode(&welcome).map_err(native_error)?),
                        }]),
                    },
                });
                self.persist_engine(engine, vec![record.entry(conversation_id)?])
            })?;
        }
        let pending = record
            .admission
            .as_ref()
            .ok_or(ClientError::StateConflict)?;
        let published = secure.publish_dm_members(&pending.request).await;
        // A rejection of a replay cannot rule out a previously accepted
        // request: the server checks device activity before nonce lookup.
        if first_attempt
            && matches!(
                &published,
                Err(ClientError::Remote {
                    status: 400 | 401 | 403 | 404 | 409 | 422 | 429,
                    ..
                })
            )
        {
            record.admission = None;
            self.with_engine(|engine| {
                engine
                    .clear_pending(group.as_bytes())
                    .map_err(native_error)?;
                self.persist_engine(engine, vec![record.entry(conversation_id)?])
            })?;
        }
        // Even on a lost response, the ordered log is authoritative. Never
        // jump over applications that arrived before this commit (zero past epochs).
        self.sync_locked(api, conversation, group).await?;
        if self.with_engine(admitted)? {
            return Ok(());
        }
        published?;
        Err(ClientError::StateConflict)
    }

    pub(super) fn resolve_admission(
        &self,
        engine: &Engine,
        record: &mut GroupRecord,
        envelope: &MlsLogEnvelope,
        epoch: i64,
        own: bool,
    ) -> Result<()> {
        let pending = record.admission.take().ok_or(ClientError::StateConflict)?;
        let request = pending.request;
        let gid = record.group_id.as_bytes();
        if envelope.conversation_id != request.conversation_id
            || envelope.mls_group_id != request.mls_group_id
            || envelope.epoch != epoch
            || request.epoch != epoch
            || !engine.has_pending_commit(gid).map_err(native_error)?
        {
            return Err(ClientError::StateConflict);
        }
        if own {
            if envelope.sender_user_id != self.account
                || envelope.payload_b64 != request.payload_b64
            {
                return Err(ClientError::Protocol("Unexpected MLS admission commit"));
            }
            engine.merge_pending(gid).map_err(native_error)?;
        } else {
            engine.clear_pending(gid).map_err(native_error)?;
            let (processed, _) = engine.process(gid, &decode(&envelope.payload_b64)?);
            if !matches!(processed.map_err(native_error)?, Processed::Commit { .. }) {
                return Err(ClientError::Protocol("Expected competing MLS commit"));
            }
        }
        Ok(())
    }
}
