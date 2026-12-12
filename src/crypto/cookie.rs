use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use hmac::{Hmac, Mac};
use parking_lot::RwLock;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const COOKIE_LEN: usize = 16;
const ROTATION_INTERVAL_SECS: u64 = 120;

/// Stateless cookie manager for DoS protection.
///
/// Generates and verifies cookies bound to a source address using HMAC-SHA256.
/// Two secrets are maintained (current + previous) to handle rotation boundary
/// races. Rotation occurs every 2 minutes.
pub struct CookieManager {
    current_secret: RwLock<[u8; 32]>,
    previous_secret: RwLock<[u8; 32]>,
    rotated_at: RwLock<Instant>,
    under_load: AtomicBool,
}

impl Default for CookieManager {
    fn default() -> Self {
        Self::new()
    }
}

impl CookieManager {
    pub fn new() -> Self {
        let mut current = [0u8; 32];
        let mut previous = [0u8; 32];
        OsRng.fill_bytes(&mut current);
        OsRng.fill_bytes(&mut previous);

        Self {
            current_secret: RwLock::new(current),
            previous_secret: RwLock::new(previous),
            rotated_at: RwLock::new(Instant::now()),
            under_load: AtomicBool::new(false),
        }
    }

    /// Rotate secrets if 2 minutes have elapsed since last rotation.
    pub fn maybe_rotate(&self) {
        let now = Instant::now();
        let should_rotate = {
            let rotated = self.rotated_at.read();
            now.duration_since(*rotated).as_secs() >= ROTATION_INTERVAL_SECS
        };

        if should_rotate {
            let mut current = self.current_secret.write();
            let mut previous = self.previous_secret.write();
            let mut rotated = self.rotated_at.write();

            // Double-check under write lock (another thread may have rotated)
            if now.duration_since(*rotated).as_secs() >= ROTATION_INTERVAL_SECS {
                *previous = *current;
                OsRng.fill_bytes(&mut *current);
                *rotated = now;
            }
        }
    }

    /// Generate a cookie for the given source address.
    pub fn generate_cookie(&self, src: SocketAddr) -> [u8; COOKIE_LEN] {
        self.maybe_rotate();
        let secret = self.current_secret.read();
        compute_cookie(&secret, src)
    }

    /// Verify a cookie against both current and previous secrets.
    pub fn verify_cookie(&self, src: SocketAddr, cookie: &[u8; COOKIE_LEN]) -> bool {
        self.maybe_rotate();

        let current = self.current_secret.read();
        let expected_current = compute_cookie(&current, src);
        if constant_time_eq(cookie, &expected_current) {
            return true;
        }
        drop(current);

        let previous = self.previous_secret.read();
        let expected_previous = compute_cookie(&previous, src);
        constant_time_eq(cookie, &expected_previous)
    }

    pub fn set_under_load(&self, val: bool) {
        self.under_load.store(val, Ordering::Relaxed);
    }

    pub fn is_under_load(&self) -> bool {
        self.under_load.load(Ordering::Relaxed)
    }
}

fn compute_cookie(secret: &[u8; 32], src: SocketAddr) -> [u8; COOKIE_LEN] {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC-SHA256 accepts any key size");

    match src.ip() {
        std::net::IpAddr::V4(v4) => mac.update(&v4.octets()),
        std::net::IpAddr::V6(v6) => mac.update(&v6.octets()),
    }
    mac.update(&src.port().to_be_bytes());

    let result = mac.finalize().into_bytes();
    let mut cookie = [0u8; COOKIE_LEN];
    cookie.copy_from_slice(&result[..COOKIE_LEN]);
    cookie
}

fn constant_time_eq(a: &[u8; COOKIE_LEN], b: &[u8; COOKIE_LEN]) -> bool {
    use subtle::ConstantTimeEq;
    bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_roundtrip() {
        let mgr = CookieManager::new();
        let addr: SocketAddr = "10.0.0.1:5000".parse().unwrap();

        let cookie = mgr.generate_cookie(addr);
        assert!(mgr.verify_cookie(addr, &cookie));
    }

    #[test]
    fn cookie_wrong_address_rejected() {
        let mgr = CookieManager::new();
        let addr1: SocketAddr = "10.0.0.1:5000".parse().unwrap();
        let addr2: SocketAddr = "10.0.0.2:5000".parse().unwrap();

        let cookie = mgr.generate_cookie(addr1);
        assert!(!mgr.verify_cookie(addr2, &cookie));
    }

    #[test]
    fn cookie_wrong_port_rejected() {
        let mgr = CookieManager::new();
        let addr1: SocketAddr = "10.0.0.1:5000".parse().unwrap();
        let addr2: SocketAddr = "10.0.0.1:5001".parse().unwrap();

        let cookie = mgr.generate_cookie(addr1);
        assert!(!mgr.verify_cookie(addr2, &cookie));
    }

    #[test]
    fn cookie_previous_secret_accepted() {
        // Verify that cookies generated before rotation are still valid
        // by checking both secrets directly.
        let mgr = CookieManager::new();
        let addr: SocketAddr = "10.0.0.1:5000".parse().unwrap();

        let cookie = mgr.generate_cookie(addr);

        // Manually force rotation by backdating rotated_at
        {
            let mut rotated = mgr.rotated_at.write();
            *rotated = Instant::now() - std::time::Duration::from_secs(ROTATION_INTERVAL_SECS + 1);
        }

        // Next operation triggers rotation: current → previous, new current generated
        // The old cookie was made with what is now the previous secret
        assert!(mgr.verify_cookie(addr, &cookie));
    }

    #[test]
    fn under_load_flag() {
        let mgr = CookieManager::new();
        assert!(!mgr.is_under_load());

        mgr.set_under_load(true);
        assert!(mgr.is_under_load());

        mgr.set_under_load(false);
        assert!(!mgr.is_under_load());
    }

    #[test]
    fn constant_time_eq_works() {
        let a = [1u8; COOKIE_LEN];
        let b = [1u8; COOKIE_LEN];
        let c = [2u8; COOKIE_LEN];

        assert!(constant_time_eq(&a, &b));
        assert!(!constant_time_eq(&a, &c));
    }

    #[test]
    fn cookie_ipv6_roundtrip() {
        let mgr = CookieManager::new();
        let addr: SocketAddr = "[::1]:5000".parse().unwrap();

        let cookie = mgr.generate_cookie(addr);
        assert!(mgr.verify_cookie(addr, &cookie));
    }
}
