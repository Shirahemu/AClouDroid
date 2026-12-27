//! Constant-time Apple IDMS Web SRP-6a (RFC 5054 2048-bit group, SHA-256, PBKDF2-HMAC-SHA256).
//!
//! Uses established, maintained cryptographic implementations:
//! - `aws-lc-rs`: SHA-256, PBKDF2-HMAC-SHA256, and `SystemRandom` CSPRNG.
//! - `crypto-bigint` (`0.6.1`, `zeroize` feature): fixed-width stack-allocated `U2048` / `U1024` /
//!   `U256` arithmetic and `ConstMontyForm` constant-time modular multiplication, subtraction,
//!   and bounded-exponent exponentiation (`pow_bounded_exp` with fixed public bit-bounds `256`
//!   and `513` so secret exponent bit-lengths never leak via timing).
//! - `subtle`: constant-time equality checks.
//! - `zeroize`: scrubs owned secret buffers and intermediate `crypto-bigint` values on drop
//!   (cannot guarantee erasure of copies made outside this crate, e.g. in OS/TLS buffers).
//!
//! Parameters match `go-core/web_auth_srp.go`:
//! - `N` = RFC 5054 2048-bit safe prime (256 bytes), `g = 2`, `H = SHA-256`
//! - `k = H(N | pad(g))`
//! - `u = H(pad(A) | pad(B))`
//! - `passwordKey = PBKDF2-HMAC-SHA256(SHA256(password) [or lowercase hex for s2k_fo], salt, iter, 32)`
//! - `x = H(salt | H(":" | passwordKey))` (Apple omits username from `x`)
//! - `S = (B - k * g^x mod N)^(a + u * x) mod N`
//! - `K = H(pad(S))`
//! - `M1 = H((H(N) xor H(pad(g))) | H(username) | salt | pad(A) | pad(B) | K)`
//! - `M2 = H(pad(A) | M1 | K)`

use std::fmt;
use std::num::NonZeroU32;

use aws_lc_rs::digest::{Context, SHA256};
use aws_lc_rs::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use crypto_bigint::modular::{ConstMontyForm, ConstMontyParams};
use crypto_bigint::{U256, U1024, U2048, Zero, impl_modulus};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{AuthError, RecoveryReason};

const GROUP_BYTES: usize = 256;
const MIN_SALT_BYTES: usize = 1;
const MAX_SALT_BYTES: usize = 128;
const MAX_PBKDF2_ITERATIONS: u32 = 1_000_000;

/// Fixed public exponent bit-bound for 256-bit secret scalars (`a` and `x`).
const SECRET_SCALAR_BITS: u32 = 256;
/// Fixed public exponent bit-bound for `a + u * x` (256-bit + 256*256-bit <= 513 bits).
const COMBINED_EXPONENT_BITS: u32 = 513;

// RFC 5054 2048-bit SRP-6a safe prime `N` (exact match to `go-core/web_auth_srp.go`).
impl_modulus!(
    SrpModulus,
    U2048,
    "ac6bdb41324a9a9bf166de5e1389582faf72b6651987ee07fc3192943db56050\
     a37329cbb4a099ed8193e0757767a13dd52312ab4b03310dcd7f48a9da04fd50\
     e8083969edb767b0cf6095179a163ab3661a05fbd5faaae82918a9962f0b93b8\
     55f97993ec975eeaa80d740adbf4ff747359d041d5c33ea71d281e446b14773b\
     ca97b43a23fb801676bd207a436c6481f1d2b9078717461a5b9d32e688f87748\
     544523b524b0d57d5ea77a2775d2ecfa032cfbdbf52fb3786160279004e57ae6\
     af874e7303ce53299ccc041c7bc308d82a5698f3a8d0c38271ae35f8e9dbfbb6\
     94b5c803d89f7ae435de236d525f54759b65e372fcd68ef20fa7111f9e4aff73"
);

type SrpField = ConstMontyForm<SrpModulus, { U2048::LIMBS }>;

/// Supported Apple IDMS SRP password-derivation protocols.
///
/// Any unknown server protocol variant fails closed with `WEB_AUTH_REQUIRED`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SrpProtocol {
    S2k,
    S2kFo,
}

impl SrpProtocol {
    pub fn parse(raw: &str) -> Result<Self, AuthError> {
        match raw.trim() {
            "s2k" => Ok(Self::S2k),
            "s2k_fo" => Ok(Self::S2kFo),
            _ => Err(AuthError::WebAuthRequired(
                RecoveryReason::UnsupportedProtocol,
            )),
        }
    }
}

/// Transient user password wrapper that is redacted in `Debug` and zeroized on drop.
///
/// Zeroization clears this owned `String` buffer on drop, but cannot guarantee erasure of
/// copies created before wrapping.
pub struct SecretPassword {
    inner: String,
}

impl SecretPassword {
    pub fn new(password: impl Into<String>) -> Result<Self, AuthError> {
        let s = password.into();
        if s.is_empty() {
            return Err(AuthError::InvalidCredentials);
        }
        Ok(Self { inner: s })
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.inner.as_bytes()
    }
}

impl Drop for SecretPassword {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl fmt::Debug for SecretPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretPassword([REDACTED])")
    }
}

/// Computed SRP-6a client proof (`M1`, `M2`) and derived session key `K`.
///
/// Redacted in `Debug` and zeroized on drop.
pub struct SrpProof {
    m1: [u8; 32],
    m2: [u8; 32],
    key: [u8; 32],
}

impl SrpProof {
    pub fn m1(&self) -> &[u8; 32] {
        &self.m1
    }

    pub fn m2(&self) -> &[u8; 32] {
        &self.m2
    }

    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    /// Constant-time comparison helper for verifying server proof `M2`.
    pub fn matches_m2(&self, candidate: &[u8]) -> bool {
        candidate.len() == self.m2.len() && bool::from(self.m2.ct_eq(candidate))
    }
}

impl Drop for SrpProof {
    fn drop(&mut self) {
        self.m1.zeroize();
        self.m2.zeroize();
        self.key.zeroize();
    }
}

impl fmt::Debug for SrpProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SrpProof([REDACTED])")
    }
}

/// Ephemeral SRP-6a client state holding the private exponent `a` and padded 256-byte `A`.
pub struct SrpClient {
    a_bytes: [u8; 32],
    a_pub: [u8; GROUP_BYTES],
}

impl SrpClient {
    /// Generates a fresh 256-bit ephemeral secret `a` via `aws-lc-rs` CSPRNG and computes
    /// `A = g^a mod N` in constant time via `crypto-bigint`.
    pub fn new_random() -> Result<Self, AuthError> {
        let rng = SystemRandom::new();
        let mut raw = [0u8; 32];
        rng.fill(&mut raw).map_err(|_| AuthError::CryptoFailure)?;
        if bool::from(raw.ct_eq(&[0u8; 32])) {
            raw[31] = 1;
        }
        Self::from_private_bytes(raw)
    }

    /// Constructs an SRP client from an explicit 32-byte non-zero private scalar `a`.
    ///
    /// Intended for deterministic known-answer and Go-interoperability tests.
    pub fn from_private_bytes(mut raw: [u8; 32]) -> Result<Self, AuthError> {
        if bool::from(raw.ct_eq(&[0u8; 32])) {
            return Err(AuthError::CryptoFailure);
        }
        let g_monty = SrpField::new(&U2048::from_u8(2));
        let a_uint = Zeroizing::new(U256::from_be_slice(&raw));
        let a_monty = g_monty.pow_bounded_exp(&a_uint, SECRET_SCALAR_BITS);
        let a_val = a_monty.retrieve();
        if bool::from(a_val.is_zero()) {
            raw.zeroize();
            return Err(AuthError::CryptoFailure);
        }
        let a_pub = a_val.to_be_bytes();
        Ok(Self {
            a_bytes: raw,
            a_pub,
        })
    }

    /// Returns the 256-byte big-endian padded client public value `A`.
    pub fn a_pub(&self) -> &[u8; GROUP_BYTES] {
        &self.a_pub
    }

    /// Derives the Apple IDMS SRP-6a password key and computes `(M1, M2, K)` in constant time
    /// from the server challenge `(salt, iterations, protocol, B)`.
    pub fn process(
        &self,
        username: &str,
        password: &SecretPassword,
        protocol: SrpProtocol,
        salt: &[u8],
        iterations: u32,
        b_pub: &[u8],
    ) -> Result<SrpProof, AuthError> {
        if username.is_empty() {
            return Err(AuthError::InvalidCredentials);
        }
        if !(MIN_SALT_BYTES..=MAX_SALT_BYTES).contains(&salt.len()) {
            return Err(AuthError::InvalidChallenge);
        }
        if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
            return Err(AuthError::InvalidChallenge);
        }
        if b_pub.is_empty() || b_pub.len() > GROUP_BYTES {
            return Err(AuthError::InvalidChallenge);
        }

        let password_key = derive_password_key(password.as_bytes(), protocol, salt, iterations)?;
        self.process_with_password_key(username, &password_key, salt, b_pub)
    }

    /// Computes `(M1, M2, K)` in constant time given an already-derived 32-byte `password_key`.
    pub fn process_with_password_key(
        &self,
        username: &str,
        password_key: &[u8; 32],
        salt: &[u8],
        b_pub: &[u8],
    ) -> Result<SrpProof, AuthError> {
        if b_pub.is_empty() || b_pub.len() > GROUP_BYTES {
            return Err(AuthError::InvalidChallenge);
        }

        let n_bytes = SrpModulus::MODULUS.as_ref().to_be_bytes();
        let g_uint = U2048::from_u8(2);
        let g_bytes = g_uint.to_be_bytes();
        let g_monty = SrpField::new(&g_uint);

        let b_pad_in = left_pad_256(b_pub)?;
        let b_uint = U2048::from_be_slice(&b_pad_in);
        let b_monty = SrpField::new(&b_uint);
        let b_reduced = b_monty.retrieve();
        if bool::from(b_reduced.is_zero()) {
            return Err(AuthError::InvalidChallenge);
        }
        let b_pad = b_reduced.to_be_bytes();

        let u_bytes = sha256_parts(&[&self.a_pub, &b_pad]);
        let u_uint = U256::from_be_slice(&u_bytes);
        if bool::from(u_uint.is_zero()) {
            return Err(AuthError::InvalidChallenge);
        }

        let k_bytes = sha256_parts(&[&n_bytes, &g_bytes]);
        let k_pad = left_pad_256(&k_bytes)?;
        let k_monty = SrpField::new(&U2048::from_be_slice(&k_pad));

        let inner_pw = Zeroizing::new(sha256_parts(&[b":", password_key]));
        let x_bytes = Zeroizing::new(sha256_parts(&[salt, inner_pw.as_slice()]));
        let x_uint = Zeroizing::new(U256::from_be_slice(x_bytes.as_slice()));

        let gx_monty = Zeroizing::new(g_monty.pow_bounded_exp(&x_uint, SECRET_SCALAR_BITS));
        let kgx_monty = Zeroizing::new(k_monty.mul(&gx_monty));
        let base_monty = Zeroizing::new(b_monty.sub(&kgx_monty));

        // Fixed-width constant-time exponent: exp = a + u * x (at most 513 bits, fits in U1024).
        let a_wide = Zeroizing::new(u256_bytes_to_u1024(&self.a_bytes));
        let u_wide = u256_bytes_to_u1024(&u_bytes);
        let x_wide = Zeroizing::new(u256_bytes_to_u1024(&x_bytes));
        let ux = Zeroizing::new(u_wide.wrapping_mul(&x_wide));
        let exp = Zeroizing::new(a_wide.wrapping_add(&ux));

        let s_monty = Zeroizing::new(base_monty.pow_bounded_exp(&exp, COMBINED_EXPONENT_BITS));
        let s_val = Zeroizing::new(s_monty.retrieve());
        let s_bytes = Zeroizing::new(s_val.to_be_bytes());
        let key = sha256_parts(&[s_bytes.as_slice()]);

        let hn = sha256_parts(&[&n_bytes]);
        let mut h_xor = sha256_parts(&[&g_bytes]);
        for (dst, src) in h_xor.iter_mut().zip(hn.iter()) {
            *dst ^= *src;
        }
        let h_user = sha256_parts(&[username.as_bytes()]);

        let m1 = sha256_parts(&[&h_xor, &h_user, salt, &self.a_pub, &b_pad, &key]);
        let m2 = sha256_parts(&[&self.a_pub, &m1, &key]);

        Ok(SrpProof { m1, m2, key })
    }
}

impl Drop for SrpClient {
    fn drop(&mut self) {
        self.a_bytes.zeroize();
    }
}

impl fmt::Debug for SrpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SrpClient([REDACTED])")
    }
}

/// Derives the 32-byte Apple IDMS SRP password key via `aws-lc-rs` SHA-256 and PBKDF2-HMAC-SHA256.
pub fn derive_password_key(
    raw_password: &[u8],
    protocol: SrpProtocol,
    salt: &[u8],
    iterations: u32,
) -> Result<Zeroizing<[u8; 32]>, AuthError> {
    let nz_iter = NonZeroU32::new(iterations).ok_or(AuthError::InvalidChallenge)?;
    let hashed = Zeroizing::new(sha256_parts(&[raw_password]));
    let mut out = Zeroizing::new([0u8; 32]);

    match protocol {
        SrpProtocol::S2k => {
            pbkdf2::derive(
                PBKDF2_HMAC_SHA256,
                nz_iter,
                salt,
                hashed.as_slice(),
                out.as_mut(),
            );
        }
        SrpProtocol::S2kFo => {
            let hex_pw = Zeroizing::new(encode_lower_hex(hashed.as_slice()));
            pbkdf2::derive(
                PBKDF2_HMAC_SHA256,
                nz_iter,
                salt,
                hex_pw.as_bytes(),
                out.as_mut(),
            );
        }
    }
    Ok(out)
}

fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut ctx = Context::new(&SHA256);
    for part in parts {
        ctx.update(part);
    }
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn left_pad_256(bytes: &[u8]) -> Result<[u8; GROUP_BYTES], AuthError> {
    if bytes.len() > GROUP_BYTES {
        return Err(AuthError::InvalidChallenge);
    }
    let mut out = [0u8; GROUP_BYTES];
    out[GROUP_BYTES - bytes.len()..].copy_from_slice(bytes);
    Ok(out)
}

fn u256_bytes_to_u1024(bytes: &[u8; 32]) -> U1024 {
    let mut buf = Zeroizing::new([0u8; 128]);
    buf[128 - 32..].copy_from_slice(bytes);
    U1024::from_be_slice(buf.as_slice())
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
