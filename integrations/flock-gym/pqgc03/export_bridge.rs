//! Public-artifact retention for the frozen PQGC-02 fixture runner.
//!
//! This module exports ciphertext and producer-reported metadata. Its receipt
//! does not authenticate the garbler or establish a settlement statement.
//! Compile its independent tests with `rustc --test export_bridge.rs`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub const SOURCE_COMMIT: &str = "7b517378b0bb5632031796f0b957f57e54a5acc9";
pub const MAX_CIPHERTEXT_BYTES: u64 = 1_100_000_000;
const BUFFER_BYTES: usize = 65_536;

/// Each string is a public SHA-256 digest. There is deliberately no extension
/// map, raw label field, seed field, or input-byte field in this export type.
pub struct PublicReceipt<'a> {
    pub producer_session_id: &'a str,
    pub ciphertext_sha256: &'a str,
    pub ciphertext_bytes: u64,
    pub gates: u64,
    pub ands: u64,
    pub input_sha256: &'a str,
    pub output_sha256: &'a str,
    pub acceptance: bool,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl PublicReceipt<'_> {
    fn encode(&self) -> io::Result<Vec<u8>> {
        for value in [
            self.producer_session_id,
            self.ciphertext_sha256,
            self.input_sha256,
            self.output_sha256,
        ] {
            if !is_digest(value) {
                return Err(invalid("public receipt requires lowercase SHA-256 digests"));
            }
        }
        if self.ands == 0
            || self.gates < self.ands
            || self.ands.checked_mul(16) != Some(self.ciphertext_bytes)
            || self.ciphertext_bytes > MAX_CIPHERTEXT_BYTES
        {
            return Err(invalid("public receipt ciphertext geometry is invalid"));
        }
        // String fields have closed alphabets, so interpolation cannot insert
        // JSON syntax or extra fields. Keep this schema synchronized with the
        // Python transport consumer's exact-key validation.
        Ok(format!(
            concat!(
                "{{\"schema\":\"pqgc03-public-export/v1\",",
                "\"producer_session_id\":\"{}\",",
                "\"ciphertext_sha256\":\"{}\",\"ciphertext_bytes\":{},",
                "\"gates\":{},\"ands\":{},\"input_sha256\":\"{}\",",
                "\"output_sha256\":\"{}\",\"acceptance\":{},",
                "\"source_commit\":\"{}\",\"mode\":\"full-composition\"}}\n"
            ),
            self.producer_session_id,
            self.ciphertext_sha256,
            self.ciphertext_bytes,
            self.gates,
            self.ands,
            self.input_sha256,
            self.output_sha256,
            self.acceptance,
            SOURCE_COMMIT,
        )
        .into_bytes())
    }
}

fn private_dir(path: &Path, must_be_new: bool) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(path) {
        Ok(()) => {}
        Err(e) if !must_be_new && e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(invalid("export directory must be a real directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(invalid("export directory must be private (mode 0700)"));
        }
    }
    Ok(())
}

fn create_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn sync_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn publish_file(temporary: &Path, destination: &Path) -> io::Result<()> {
    // link(2) fails if the destination exists, unlike rename(2). Both files
    // are in the same newly created private session directory.
    fs::hard_link(temporary, destination)?;
    fs::remove_file(temporary)?;
    Ok(())
}

/// Retain a checked ciphertext before the fixture runner deletes its temporary
/// copy. The receipt is published last as the completion marker. On error,
/// the source remains available and any incomplete directory remains visibly
/// incomplete; retrying an existing session never overwrites it.
///
/// The operator must control the parent of `root` and the source directory.
/// SHA-256 is checked by the runner before this call, and the Python package
/// builder hashes the retained bytes again before it admits the receipt.
pub fn export_ciphertext(
    source: &Path,
    root: &Path,
    receipt: &PublicReceipt<'_>,
) -> io::Result<PathBuf> {
    let encoded = receipt.encode()?;
    let before = fs::symlink_metadata(source)?;
    if !before.is_file() || before.file_type().is_symlink() {
        return Err(invalid("ciphertext source must be a regular file"));
    }
    let mut input = File::open(source)?;
    let opened = input.metadata()?;
    if !opened.is_file() || opened.len() != receipt.ciphertext_bytes {
        return Err(invalid("ciphertext source byte count differs from receipt"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != opened.dev() || before.ino() != opened.ino() {
            return Err(invalid("ciphertext source changed while opening"));
        }
    }
    private_dir(root, false)?;
    let parent = root.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    sync_directory(parent)?;
    let session = root.join(receipt.producer_session_id);
    private_dir(&session, true)?;
    sync_directory(root)?;

    let ciphertext_part = session.join("ciphertext.part");
    let mut output = create_private(&ciphertext_part)?;
    let mut buffer = [0u8; BUFFER_BYTES];
    let mut remaining = receipt.ciphertext_bytes;
    while remaining > 0 {
        let take = remaining.min(BUFFER_BYTES as u64) as usize;
        let got = input.read(&mut buffer[..take])?;
        if got == 0 {
            return Err(invalid("ciphertext source truncated during export"));
        }
        output.write_all(&buffer[..got])?;
        remaining -= got as u64;
    }
    if input.read(&mut buffer[..1])? != 0 {
        return Err(invalid("ciphertext source extended during export"));
    }
    output.flush()?;
    output.sync_all()?;
    drop(output);
    publish_file(&ciphertext_part, &session.join("ciphertext.ct"))?;
    sync_directory(&session)?;

    let receipt_part = session.join("public-receipt.part");
    let mut output = create_private(&receipt_part)?;
    output.write_all(&encoded)?;
    output.flush()?;
    output.sync_all()?;
    drop(output);
    publish_file(&receipt_part, &session.join("public-receipt.json"))?;
    sync_directory(&session)?;
    sync_directory(root)?;
    Ok(session)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);
    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    struct Sandbox(PathBuf);
    impl Sandbox {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "pqgc03-export-test-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::SeqCst)
            ));
            private_dir(&path, true).unwrap();
            Self(path)
        }
        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }
    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn receipt(bytes: u64) -> PublicReceipt<'static> {
        PublicReceipt {
            producer_session_id: DIGEST,
            ciphertext_sha256: DIGEST,
            ciphertext_bytes: bytes,
            gates: bytes,
            ands: bytes / 16,
            input_sha256: DIGEST,
            output_sha256: DIGEST,
            acceptance: false,
        }
    }

    #[test]
    fn copies_multiple_buffers_and_publishes_public_receipt_last() {
        let temp = Sandbox::new();
        let source = temp.path("source.ct");
        let bytes: Vec<u8> = (0..(BUFFER_BYTES * 2 + 16)).map(|i| (i % 251) as u8).collect();
        fs::write(&source, &bytes).unwrap();
        let expected = receipt(bytes.len() as u64);
        let session = export_ciphertext(&source, &temp.path("exports"), &expected).unwrap();
        assert_eq!(fs::read(&source).unwrap(), bytes);
        assert_eq!(fs::read(session.join("ciphertext.ct")).unwrap(), bytes);
        assert_eq!(fs::read(session.join("public-receipt.json")).unwrap(), expected.encode().unwrap());
        assert!(!session.join("ciphertext.part").exists());
        assert!(!session.join("public-receipt.part").exists());
    }

    #[test]
    fn duplicate_session_cannot_overwrite_existing_artifact() {
        let temp = Sandbox::new();
        let source = temp.path("source.ct");
        fs::write(&source, [0u8; 16]).unwrap();
        let root = temp.path("exports");
        let r = receipt(16);
        let session = export_ciphertext(&source, &root, &r).unwrap();
        fs::write(&source, [1u8; 16]).unwrap();
        assert_eq!(export_ciphertext(&source, &root, &r).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(session.join("ciphertext.ct")).unwrap(), [0u8; 16]);
    }

    #[test]
    fn wrong_size_never_publishes_a_receipt() {
        let temp = Sandbox::new();
        let source = temp.path("source.ct");
        let root = temp.path("exports");
        for len in [0usize, 15, 17] {
            fs::write(&source, vec![0u8; len]).unwrap();
            assert!(export_ciphertext(&source, &root, &receipt(16)).is_err());
            assert!(source.exists());
            assert!(!root.exists());
        }
    }

    #[test]
    fn closed_schema_rejects_injection_and_bad_geometry() {
        for digest in ["../escape", "ABCD", "\"seed\":\"leak\""] {
            let mut r = receipt(16);
            r.producer_session_id = digest;
            assert!(r.encode().is_err());
        }
        let mut r = receipt(16);
        r.ands = u64::MAX;
        assert!(r.encode().is_err());
        let mut r = receipt(16);
        r.gates = 0;
        assert!(r.encode().is_err());
        assert!(receipt(MAX_CIPHERTEXT_BYTES + 16).encode().is_err());
        assert!(receipt(0).encode().is_err());
    }

    #[test]
    fn incomplete_session_is_never_reused() {
        let temp = Sandbox::new();
        let source = temp.path("source.ct");
        fs::write(&source, [0u8; 16]).unwrap();
        let root = temp.path("exports");
        private_dir(&root, true).unwrap();
        private_dir(&root.join(DIGEST), true).unwrap();
        assert!(export_ciphertext(&source, &root, &receipt(16)).is_err());
        assert!(!root.join(DIGEST).join("public-receipt.json").exists());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinks_and_shared_directories_and_keeps_private_modes() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let temp = Sandbox::new();
        let source = temp.path("source.ct");
        fs::write(&source, [0u8; 16]).unwrap();
        let source_link = temp.path("source-link.ct");
        symlink(&source, &source_link).unwrap();
        assert!(export_ciphertext(&source_link, &temp.path("exports"), &receipt(16)).is_err());
        let actual_root = temp.path("actual-root");
        private_dir(&actual_root, true).unwrap();
        let root_link = temp.path("root-link");
        symlink(&actual_root, &root_link).unwrap();
        assert!(export_ciphertext(&source, &root_link, &receipt(16)).is_err());
        fs::set_permissions(&actual_root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(export_ciphertext(&source, &actual_root, &receipt(16)).is_err());
        fs::set_permissions(&actual_root, fs::Permissions::from_mode(0o700)).unwrap();
        let session = export_ciphertext(&source, &actual_root, &receipt(16)).unwrap();
        for filename in ["ciphertext.ct", "public-receipt.json"] {
            assert_eq!(fs::metadata(session.join(filename)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(fs::metadata(session).unwrap().permissions().mode() & 0o777, 0o700);
    }
}
