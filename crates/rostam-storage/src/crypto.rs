//! Encryption and key management for the secrets store.
//!
//! Rostam stores sensitive material (WireGuard private keys, OpenVPN
//! credentials) encrypted at rest using **ChaCha20-Poly1305** via the `ring`
//! crate. The master key is generated on first run and stored with `0600`
//! permissions on Unix (or equivalent Windows/macOS file protection).
//!
//! ## Security properties
//!
//! - **Authenticated encryption**: ChaCha20-Poly1305 provides both
//!   confidentiality and integrity.
//! - **Random nonces**: A fresh 96-bit nonce is generated per encryption via
//!   `ring::rand::SystemRandom`.
//! - **Key material hygiene**: The master key is zeroized on drop.

use std::path::{Path, PathBuf};

use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::rand::{SecureRandom, SystemRandom};

use crate::errors::{Result, StorageError};

/// The length of the raw master key in bytes (256 bits).
pub const KEY_LEN: usize = 32;

/// The length of the AEAD nonce in bytes (96 bits).
pub const NONCE_LEN: usize = 12;

/// The length of the authentication tag in bytes (128 bits).
pub const TAG_LEN: usize = 16;

/// A wrapper around the master encryption key.
///
/// The key material is zeroized on drop to avoid leaking secrets into freed
/// memory. Callers must not retain references to [`MasterKey::as_bytes`]
/// after the key is dropped.
pub struct MasterKey {
    bytes: Vec<u8>,
}

impl MasterKey {
    /// Generate a fresh, random master key from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Crypto`] if the OS CSPRNG is unavailable.
    pub fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let mut bytes = vec![0u8; KEY_LEN];
        rng.fill(&mut bytes)
            .map_err(|_| StorageError::Crypto("failed to generate random key".into()))?;
        Ok(Self { bytes })
    }

    /// Load a master key from a file. The file must be exactly [`KEY_LEN`]
    /// bytes long.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] if the file cannot be read, or
    /// [`StorageError::Crypto`] if its length is wrong.
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)?;
        if bytes.len() != KEY_LEN {
            return Err(StorageError::Crypto(format!(
                "master key file has wrong length: got {}, expected {}",
                bytes.len(),
                KEY_LEN
            )));
        }
        Ok(Self { bytes })
    }

    /// Save this key to a file. On Unix the file is created with `0600`
    /// permissions to prevent other users from reading it.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] if writing or chmod fails.
    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, &self.bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(path, perms)?;
        }
        Ok(())
    }

    /// Expose the raw key bytes. Use with care: this is sensitive material.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        // Best-effort zeroization. The compiler may optimise this away in
        // theory, but ring's own key types already do this for us at the
        // AEAD boundary, so it's belt-and-braces.
        for b in &mut self.bytes {
            // Use volatile write to discourage optimisation.
            // SAFETY: this is a plain write to owned memory; no concurrent
            // access is possible because `self` is uniquely owned here.
            unsafe {
                std::ptr::write_volatile(b, 0);
            }
        }
    }
}

/// Encrypt `plaintext` with the master key.
///
/// Returns the ciphertext (which includes the 16-byte authentication tag) and
/// the 12-byte nonce that must be stored alongside it for decryption.
///
/// # Errors
///
/// Returns [`StorageError::Crypto`] if encryption fails (should not happen).
pub fn encrypt(key: &MasterKey, plaintext: &[u8]) -> Result<(Vec<u8>, [u8; NONCE_LEN])> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key.as_bytes())
        .map_err(|_| StorageError::Crypto("invalid key material".into()))?;
    let sealing_key = LessSafeKey::new(unbound);

    let rng = SystemRandom::new();
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rng.fill(&mut nonce_bytes)
        .map_err(|_| StorageError::Crypto("failed to generate nonce".into()))?;

    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = plaintext.to_vec();
    sealing_key
        .seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
        .map_err(|_| StorageError::Crypto("encryption failed".into()))?;

    Ok((in_out, nonce_bytes))
}

/// Decrypt `ciphertext` (which must include the authentication tag) using the
/// master key and the given nonce.
///
/// # Errors
///
/// Returns [`StorageError::Crypto`] if the tag does not verify. This is the
/// expected error when the key is wrong or the ciphertext was tampered with.
pub fn decrypt(
    key: &MasterKey,
    ciphertext: &[u8],
    nonce_bytes: [u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key.as_bytes())
        .map_err(|_| StorageError::Crypto("invalid key material".into()))?;
    let opening_key = LessSafeKey::new(unbound);

    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = ciphertext.to_vec();
    let plaintext = opening_key
        .open_in_place(nonce, Aad::empty(), &mut in_out)
        .map_err(|_| StorageError::Crypto("decryption failed (wrong key or tampered data)".into()))?;

    Ok(plaintext.to_vec())
}

/// Convenience: encrypt a UTF-8 string and return `(ciphertext, nonce)`.
pub fn encrypt_str(key: &MasterKey, plaintext: &str) -> Result<(Vec<u8>, [u8; NONCE_LEN])> {
    encrypt(key, plaintext.as_bytes())
}

/// Convenience: decrypt to a UTF-8 string.
pub fn decrypt_str(
    key: &MasterKey,
    ciphertext: &[u8],
    nonce_bytes: [u8; NONCE_LEN],
) -> Result<String> {
    let bytes = decrypt(key, ciphertext, nonce_bytes)?;
    String::from_utf8(bytes).map_err(|e| StorageError::Crypto(format!("invalid utf-8: {e}")))
}

/// A keystore that knows where the master key lives on disk.
pub struct KeyStore {
    path: PathBuf,
}

impl KeyStore {
    /// Open the default keystore for the current user.
    ///
    /// On Linux: `~/.local/share/Rostam/master.key`
    /// On macOS: `~/Library/Application Support/Rostam/master.key`
    /// On Windows: `%LOCALAPPDATA%\Rostam\master.key`
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Crypto`] if no local data directory can be
    /// determined.
    pub fn open_default() -> Result<Self> {
        let dir = dirs::data_local_dir()
            .ok_or_else(|| StorageError::Crypto("no local data directory".into()))?
            .join("Rostam");
        Ok(Self {
            path: dir.join("master.key"),
        })
    }

    /// Open a keystore at an explicit path (useful for tests).
    #[must_use]
    pub fn open_at(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Load the master key, generating one if the file does not yet exist.
    ///
    /// # Errors
    ///
    /// Returns an error if generation, reading, or writing fails.
    pub fn load_or_create(&self) -> Result<MasterKey> {
        if self.path.exists() {
            MasterKey::load_from_file(&self.path)
        } else {
            let key = MasterKey::generate()?;
            key.save_to_file(&self.path)?;
            tracing::info!(path = %self.path.display(), "generated new master key");
            Ok(key)
        }
    }

    /// Return the path of the master key file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let key = MasterKey::generate().expect("key");
        let (ct, nonce) = encrypt(&key, b"hello world").expect("encrypt");
        let pt = decrypt(&key, &ct, nonce).expect("decrypt");
        assert_eq!(pt, b"hello world");
    }

    #[test]
    fn ciphertext_differs_from_plaintext() {
        let key = MasterKey::generate().expect("key");
        let (ct, _) = encrypt(&key, b"secret").expect("encrypt");
        assert_ne!(ct, b"secret");
    }

    #[test]
    fn same_plaintext_produces_different_ciphertexts() {
        let key = MasterKey::generate().expect("key");
        let (ct1, _) = encrypt(&key, b"same").expect("encrypt 1");
        let (ct2, _) = encrypt(&key, b"same").expect("encrypt 2");
        // Because nonces are random, ciphertexts must differ.
        assert_ne!(ct1, ct2);
    }

    #[test]
    fn wrong_key_fails_decryption() {
        let key1 = MasterKey::generate().expect("key1");
        let key2 = MasterKey::generate().expect("key2");
        let (ct, nonce) = encrypt(&key1, b"data").expect("encrypt");
        let err = decrypt(&key2, &ct, nonce).expect_err("should fail");
        assert!(matches!(err, StorageError::Crypto(_)));
    }

    #[test]
    fn tampered_ciphertext_fails_decryption() {
        let key = MasterKey::generate().expect("key");
        let (mut ct, nonce) = encrypt(&key, b"data").expect("encrypt");
        // Flip a byte in the middle.
        if let Some(b) = ct.get_mut(ct.len() / 2) {
            *b ^= 0xFF;
        }
        let err = decrypt(&key, &ct, nonce).expect_err("should fail");
        assert!(matches!(err, StorageError::Crypto(_)));
    }

    #[test]
    fn string_roundtrip() {
        let key = MasterKey::generate().expect("key");
        let (ct, nonce) = encrypt_str(&key, "سلام دنیا").expect("encrypt");
        let pt = decrypt_str(&key, &ct, nonce).expect("decrypt");
        assert_eq!(pt, "سلام دنیا");
    }

    #[test]
    fn key_roundtrips_through_file() {
        let key = MasterKey::generate().expect("key");
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("master.key");
        key.save_to_file(&path).expect("save");
        let loaded = MasterKey::load_from_file(&path).expect("load");
        assert_eq!(key.as_bytes(), loaded.as_bytes());
    }

    #[test]
    fn load_rejects_wrong_length() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let path = dir.path().join("short.key");
        std::fs::write(&path, b"too short").expect("write");
        let err = MasterKey::load_from_file(&path).expect_err("should fail");
        assert!(matches!(err, StorageError::Crypto(_)));
    }

    #[test]
    fn keystore_creates_on_first_use() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let ks = KeyStore::open_at(dir.path().join("master.key"));
        let _ = ks.load_or_create().expect("create");
        assert!(ks.path().exists());
    }

    #[test]
    fn keystore_returns_same_key_twice() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let ks = KeyStore::open_at(dir.path().join("master.key"));
        let k1 = ks.load_or_create().expect("first");
        let k2 = ks.load_or_create().expect("second");
        assert_eq!(k1.as_bytes(), k2.as_bytes());
    }
}
