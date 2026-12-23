use crate::{audit, model::Vault, platform};
use anyhow::{Context, Result, anyhow, bail, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"KEYRUN\x01\0";
const SALT_END: usize = 24;
const WRAP_HEADER: usize = 48;
const WRAPPED_END: usize = 96;
const DATA_HEADER: usize = 120;
const MAX_VAULT: u64 = 4 * 1024 * 1024;

pub type DataKey = Zeroizing<[u8; 32]>;

pub struct Store {
    pub directory: PathBuf,
}

impl Store {
    pub fn file(&self) -> PathBuf {
        self.directory.join("vault.kr")
    }

    pub fn gate(&self) -> Result<File> {
        platform::owner_directory(&self.directory, false, false)?;
        let file = platform::open_checked(
            &self.directory.join("vault.lock"),
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .clone(),
        )
        .context("could not open the vault lock file")?;
        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => Ok(file),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                bail!("vault is busy or unlocked; run keyrun lock before changing it")
            }
            Err(_) => bail!("could not acquire the vault lock"),
        }
    }

    pub fn read(&self) -> Result<Envelope> {
        platform::owner_directory(&self.directory, false, false)?;
        let bytes =
            platform::read_private(&self.file(), MAX_VAULT).context("could not read the vault")?;
        ensure!(
            bytes.len() >= DATA_HEADER + 16 && bytes.starts_with(MAGIC),
            "invalid or unsupported vault format"
        );
        Ok(Envelope { bytes })
    }

    pub fn init(&self, password: &str) -> Result<()> {
        platform::owner_directory(&self.directory, false, true)?;
        let _gate = self.gate()?;
        ensure!(!self.file().try_exists()?, "vault already exists");
        let mut header = [0; WRAP_HEADER];
        header[..MAGIC.len()].copy_from_slice(MAGIC);
        random(&mut header[MAGIC.len()..])?;
        let mut key = DataKey::new([0; 32]);
        random(&mut key[..])?;
        let wrapping_key = derive(password, &header[MAGIC.len()..SALT_END])?;
        let wrapped = encrypt(&wrapping_key, &header[SALT_END..], &header, &key[..])?;
        let mut prefix = [0; WRAPPED_END];
        prefix[..WRAP_HEADER].copy_from_slice(&header);
        prefix[WRAP_HEADER..].copy_from_slice(&wrapped);
        audit::record(&self.directory, platform::uid(), "init", None, "started")?;
        self.write(&prefix, &key, &Vault::default(), true)?;
        audit::record(&self.directory, platform::uid(), "init", None, "completed")
            .context("vault created, but audit completion could not be written")
    }

    pub fn save(&self, envelope: &Envelope, key: &DataKey, vault: &Vault) -> Result<()> {
        self.write(&envelope.bytes[..WRAPPED_END], key, vault, false)
    }

    fn write(&self, wrapped: &[u8], key: &DataKey, vault: &Vault, new: bool) -> Result<()> {
        let mut header = [0; DATA_HEADER];
        header[..WRAPPED_END].copy_from_slice(wrapped);
        random(&mut header[WRAPPED_END..])?;
        let mut plaintext = Zeroizing::new(Vec::new());
        serde_json::to_writer(&mut *plaintext, vault)
            .map_err(|_| anyhow!("could not encode vault"))?;
        ensure!(
            plaintext.len() as u64 + DATA_HEADER as u64 + 16 <= MAX_VAULT,
            "vault exceeds its size limit"
        );
        let ciphertext = encrypt(key, &header[WRAPPED_END..], &header, &plaintext)?;
        drop(plaintext);
        let mut temporary = tempfile::NamedTempFile::new_in(&self.directory)
            .context("could not create temporary vault file")?;
        temporary.write_all(&header)?;
        temporary.write_all(&ciphertext)?;
        temporary.as_file().sync_all()?;
        if new {
            temporary
                .persist_noclobber(self.file())
                .map_err(|error| error.error)?;
        } else {
            temporary
                .persist(self.file())
                .map_err(|error| error.error)?;
        }
        File::open(&self.directory)?
            .sync_all()
            .context("vault replaced, but directory sync failed")?;
        Ok(())
    }
}

pub struct Envelope {
    bytes: Zeroizing<Vec<u8>>,
}

impl Envelope {
    pub fn key_from_password(&self, password: &str) -> Result<DataKey> {
        let wrapping_key = derive(password, &self.bytes[MAGIC.len()..SALT_END])?;
        let unwrapped = decrypt(
            &wrapping_key,
            &self.bytes[SALT_END..WRAP_HEADER],
            &self.bytes[..WRAP_HEADER],
            &self.bytes[WRAP_HEADER..WRAPPED_END],
        )
        .map_err(|_| anyhow!("incorrect master password or damaged vault"))?;
        key_from_bytes(&unwrapped)
    }

    pub fn open(&self, key: &DataKey) -> Result<Vault> {
        let plaintext = decrypt(
            key,
            &self.bytes[WRAPPED_END..DATA_HEADER],
            &self.bytes[..DATA_HEADER],
            &self.bytes[DATA_HEADER..],
        )?;
        let vault: Vault =
            serde_json::from_slice(&plaintext).map_err(|_| anyhow!("could not decode vault"))?;
        vault.session.validate()?;
        Ok(vault)
    }

    pub fn save_to_keychain(&self, key: &DataKey) -> Result<()> {
        let encoded = Zeroizing::new(STANDARD.encode(&key[..]));
        self.keychain_entry()?
            .set_password(&encoded)
            .map_err(|_| anyhow!("could not save the data key to the native keychain"))
    }

    pub fn remove_from_keychain(&self) -> Result<()> {
        match self.keychain_entry()?.delete_credential() {
            Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
            Err(_) => bail!("could not remove the native keychain entry"),
        }
    }

    fn keychain_entry(&self) -> Result<keyring_core::Entry> {
        use keyring_core::api::CredentialStoreApi;
        #[cfg(target_os = "macos")]
        let store = apple_native_keyring_store::keychain::Store::new();
        #[cfg(target_os = "linux")]
        let store = zbus_secret_service_keyring_store::Store::new();
        store
            .map_err(|_| anyhow!("native keychain unavailable"))?
            .build(
                "Keyrun local vault",
                &hex(&self.bytes[MAGIC.len()..SALT_END]),
                None,
            )
            .map_err(|_| anyhow!("could not open native keychain entry"))
    }

    pub fn key_from_keychain(&self) -> Result<DataKey> {
        let encoded = Zeroizing::new(
            self.keychain_entry()?
                .get_secret()
                .map_err(|_| anyhow!("could not read the native keychain entry"))?,
        );
        let bytes = Zeroizing::new(
            STANDARD
                .decode(&encoded[..])
                .map_err(|_| anyhow!("invalid native keychain entry"))?,
        );
        key_from_bytes(&bytes)
    }
}

fn key_from_bytes(bytes: &[u8]) -> Result<DataKey> {
    ensure!(bytes.len() == 32, "invalid data key length");
    let mut key = DataKey::new([0; 32]);
    key.copy_from_slice(bytes);
    Ok(key)
}

fn derive(password: &str, salt: &[u8]) -> Result<DataKey> {
    let params = Params::new(65_536, 3, 1, Some(32))
        .map_err(|_| anyhow!("invalid key derivation parameters"))?;
    let mut key = DataKey::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut key[..])
        .map_err(|_| anyhow!("password key derivation failed"))?;
    Ok(key)
}

fn encrypt(key: &DataKey, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    XChaCha20Poly1305::new(key.as_ref().into())
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow!("vault encryption failed"))
}

fn decrypt(
    key: &DataKey,
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    XChaCha20Poly1305::new(key.as_ref().into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| anyhow!("vault authentication failed"))
}

pub fn random(bytes: &mut [u8]) -> Result<()> {
    getrandom::fill(bytes).map_err(|_| anyhow!("system random generator unavailable"))
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(output, "{byte:02x}");
    }
    output
}
