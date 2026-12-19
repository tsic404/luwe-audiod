//! Trusted authorization sources for system writes and capture/monitor consent.
//!
//! The file-backed source is owned by the deployment (root or service user);
//! every query re-reads the document so revocation and expiry take effect at
//! the next boundary check. Missing or invalid documents fail closed with
//! `authority_unavailable`.

use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::audio::{ConnectionInfo, ConsentRecord, SystemAuthorization, SystemPermit};
use crate::model::StreamCategory;
use crate::protocol::{
    ProcessRef, ProtocolError, Ref, ERR_AUTHORITY_UNAVAILABLE, ERR_EXPIRED, ERR_NOT_AUTHORIZED,
    ERR_REVOKED,
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthorizationDocument {
    #[serde(default)]
    pub permits: Vec<SystemPermit>,
    #[serde(default)]
    pub consents: Vec<ConsentRecord>,
}

pub struct FileAuthorizationSource {
    path: PathBuf,
}

impl FileAuthorizationSource {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    fn load(&self) -> Result<AuthorizationDocument, ProtocolError> {
        let bytes = fs::read(&self.path).map_err(|error| {
            ProtocolError::with_detail(
                ERR_AUTHORITY_UNAVAILABLE,
                format!(
                    "authorization source {} unavailable: {error}",
                    self.path.display()
                ),
            )
        })?;
        serde_json::from_slice(&bytes).map_err(|error| {
            ProtocolError::with_detail(
                ERR_AUTHORITY_UNAVAILABLE,
                format!(
                    "authorization source {} invalid: {error}",
                    self.path.display()
                ),
            )
        })
    }
}

impl SystemAuthorization for FileAuthorizationSource {
    fn system_permit(
        &self,
        conn: &ConnectionInfo,
        action: &str,
        target: &Ref,
        intent: &Json,
        now: u64,
    ) -> Result<SystemPermit, ProtocolError> {
        let document = self.load()?;
        let mut revoked = false;
        let mut expired = false;
        for permit in document.permits {
            if permit.uid != conn.peer.uid
                || permit.process != conn.peer.process()
                || permit.action != action
                || permit.target != *target
                || permit.intent != *intent
            {
                continue;
            }
            if permit.revoked {
                revoked = true;
                continue;
            }
            if permit.expires_at_ns <= now {
                expired = true;
                continue;
            }
            return Ok(permit);
        }
        if revoked {
            Err(ProtocolError::new(ERR_REVOKED))
        } else if expired {
            Err(ProtocolError::new(ERR_EXPIRED))
        } else {
            Err(ProtocolError::new(ERR_NOT_AUTHORIZED))
        }
    }

    fn consent(
        &self,
        uid: u32,
        process: ProcessRef,
        category: StreamCategory,
        endpoint: &Ref,
        now: u64,
    ) -> Result<ConsentRecord, ProtocolError> {
        let document = self.load()?;
        let mut revoked = false;
        let mut expired = false;
        for consent in document.consents {
            if consent.uid != uid
                || consent.process != process
                || consent.category != category
                || consent.endpoint.id != endpoint.id
                || consent.endpoint.generation != endpoint.generation
            {
                continue;
            }
            if consent.revoked {
                revoked = true;
                continue;
            }
            if consent.expires_at_ns <= now {
                expired = true;
                continue;
            }
            return Ok(consent);
        }
        if revoked {
            Err(ProtocolError::new(ERR_REVOKED))
        } else if expired {
            Err(ProtocolError::new(ERR_EXPIRED))
        } else {
            Err(ProtocolError::new(ERR_NOT_AUTHORIZED))
        }
    }
}
