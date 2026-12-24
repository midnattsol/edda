//! A child may connect immediately after spawn. Only dispatch its requests
//! once the host has published the session's policy and protection context.
use super::*;

#[must_use = "publish the session context and activate the token or drop it to cancel"]
pub struct PendingAdapterToken {
    registry: Arc<ScopedAdapterTokenRegistry>,
    digest: String,
    activated: bool,
}

impl PendingAdapterToken {
    pub fn activate(mut self) {
        let mut records = self
            .registry
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(record) = records.get_mut(&self.digest) {
            // Never undo a concurrent revocation.
            record.pending = false;
        }
        self.activated = true;
        self.registry.changed.notify_all();
    }
}

impl Drop for PendingAdapterToken {
    fn drop(&mut self) {
        if !self.activated {
            self.registry
                .records
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.digest);
            self.registry.changed.notify_all();
        }
    }
}

impl ScopedAdapterTokenRegistry {
    /// Prepare a credential for a child whose session is still being created.
    /// The returned guard stays with the host and never crosses the bridge.
    pub fn prepare_token(
        self: &Arc<Self>,
        spec: ScopedTokenSpec,
    ) -> Result<(IssuedAdapterToken, PendingAdapterToken), AdapterBridgeError> {
        let token = self.issue(spec, true)?;
        let pending = PendingAdapterToken {
            registry: Arc::clone(self),
            digest: sha256_hex(token.expose_token().as_bytes()),
            activated: false,
        };
        Ok((token, pending))
    }

    pub(super) fn ready_record(
        &self,
        digest: &str,
        now: Instant,
    ) -> Result<(Option<ScopedTokenRecord>, Instant), RpcErrorObject> {
        let records = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending = |r: &ScopedTokenRecord| r.pending && !r.revoked;
        let Some(record) = records.get(digest) else {
            return Ok((None, now));
        };
        if !pending(record) {
            return Ok((Some(record.clone()), now));
        }
        let started = Instant::now();
        let limit = ADAPTER_BRIDGE_TIMEOUT.min(record.expires_at.saturating_duration_since(now));
        // Release the registry lock while waiting. Re-read all grant attributes
        // after publication, failure, revocation or expiry before checking access.
        let (records, _) = self
            .changed
            .wait_timeout_while(records, limit, |entries| {
                entries.get(digest).is_some_and(pending)
            })
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let elapsed = started.elapsed();
        let record = records.get(digest);
        if elapsed >= limit || record.is_some_and(pending) {
            return Err(RpcErrorObject::new(
                ERR_CAPABILITY_DENIED,
                "adapter session is not ready",
            ));
        }
        Ok((record.cloned(), now + elapsed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{RecvTimeoutError, sync_channel};

    fn spec() -> ScopedTokenSpec {
        ScopedTokenSpec::for_session(
            "fixture",
            ExecutionSessionId::new("session"),
            vec![PluginCapability::AgentRegister],
        )
    }

    fn verify(
        registry: &ScopedAdapterTokenRegistry,
        token: &IssuedAdapterToken,
    ) -> Result<ScopedTokenGrant, RpcErrorObject> {
        let peer = BridgePeerIdentity {
            os_uid: spec().expected_peer_uid,
            os_pid: Some(std::process::id()),
            trust: IdentityTrust::VerifiedOs,
        };
        registry.verify_token(
            token.expose_token(),
            &peer,
            Some("fixture"),
            Some(&token.session_id),
            Some(PluginCapability::AgentRegister),
        )
    }

    #[test]
    fn early_request_waits_for_publication_without_blocking_other_credentials() {
        let registry = Arc::new(ScopedAdapterTokenRegistry::new());
        let (token, activation) = registry.prepare_token(spec()).unwrap();
        assert_eq!(registry.active_count(), 0);
        let (started, ready) = sync_channel(0);
        let (tx, rx) = sync_channel(1);
        thread::scope(|scope| {
            scope.spawn(|| {
                started.send(()).unwrap();
                tx.send(verify(&registry, &token)).unwrap();
            });
            ready.recv().unwrap();
            assert!(matches!(
                rx.recv_timeout(Duration::from_millis(20)),
                Err(RecvTimeoutError::Timeout)
            ));
            let other = registry.issue_token(spec()).unwrap();
            assert!(verify(&registry, &other).is_ok());
            activation.activate();
            let grant = rx.recv_timeout(ADAPTER_BRIDGE_TIMEOUT).unwrap().unwrap();
            assert_eq!(grant.token_id, token.token_id);
        });
    }

    #[test]
    fn failed_launch_or_revocation_cannot_be_activated_later() {
        let registry = Arc::new(ScopedAdapterTokenRegistry::new());
        let (aborted, pending) = registry.prepare_token(spec()).unwrap();
        drop(pending);
        assert!(verify(&registry, &aborted).is_err());
        let (revoked, pending) = registry.prepare_token(spec()).unwrap();
        assert_eq!(registry.revoke_session(None, &revoked.session_id), 1);
        pending.activate();
        assert!(verify(&registry, &revoked).is_err());
        assert_eq!(registry.active_count(), 0);
    }

    #[test]
    fn waiting_for_context_does_not_extend_expiry() {
        let registry = Arc::new(ScopedAdapterTokenRegistry::new());
        let (expired, pending) = registry
            .prepare_token(spec().with_ttl(Duration::from_millis(10)))
            .unwrap();
        assert!(verify(&registry, &expired).is_err());
        pending.activate();
        assert!(verify(&registry, &expired).is_err());
        assert_eq!(registry.active_count(), 0);
    }
}
