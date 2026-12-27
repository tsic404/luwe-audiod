//! C-R2 lease issuance, expiry, revocation epochs and capability checks.

use rand::RngCore;

use crate::protocol::{
    Meta, ProtocolError, ERR_EXPIRED, ERR_NOT_AUTHORIZED, ERR_REVOKED, ERR_STALE_GENERATION,
};

pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn capability() -> String {
    random_hex(32)
}

pub fn reference_id() -> String {
    random_hex(16)
}

pub fn check_meta_generation(
    meta: &Meta,
    authority_generation: &str,
    request_expired: bool,
) -> Result<(), ProtocolError> {
    if request_expired {
        return Err(ProtocolError::new(crate::protocol::ERR_REQUEST_EXPIRED));
    }
    if meta.authority_generation != authority_generation {
        return Err(ProtocolError::new(ERR_STALE_GENERATION));
    }
    Ok(())
}

pub fn check_lease_usable(
    capability_matches: bool,
    state_revoked: bool,
    expires_at_ns: u64,
    now_ns: u64,
    revocation_epoch: u64,
    expected_epoch: u64,
) -> Result<(), ProtocolError> {
    if !capability_matches {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    if state_revoked || revocation_epoch != expected_epoch {
        return Err(ProtocolError::new(ERR_REVOKED));
    }
    if now_ns >= expires_at_ns {
        return Err(ProtocolError::new(ERR_EXPIRED));
    }
    Ok(())
}
