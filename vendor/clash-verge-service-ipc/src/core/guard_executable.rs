use sha2::{Digest as _, Sha256};
use std::path::{Path, PathBuf};

#[cfg(target_os = "macos")]
use std::{os::unix::fs::MetadataExt as _, sync::Mutex};

#[cfg(target_os = "macos")]
#[derive(Clone, Debug, PartialEq, Eq)]
struct FileIdentity {
    path: PathBuf,
    device: u64,
    inode: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
    mode: u32,
    uid: u32,
    gid: u32,
}

#[cfg(target_os = "macos")]
impl FileIdentity {
    fn read(path: &Path) -> Option<Self> {
        let metadata = std::fs::symlink_metadata(path).ok()?;
        if !metadata.file_type().is_file() {
            return None;
        }
        Some(Self {
            path: path.to_owned(),
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.size(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
        })
    }
}

#[cfg(target_os = "macos")]
#[derive(Default)]
struct DigestCache(Option<(FileIdentity, String)>);

#[cfg(target_os = "macos")]
impl DigestCache {
    fn get(&self, identity: &FileIdentity) -> Option<String> {
        self.0
            .as_ref()
            .filter(|(cached, _)| cached == identity)
            .map(|(_, digest)| digest.clone())
    }

    fn put(&mut self, identity: FileIdentity, digest: String) {
        self.0 = Some((identity, digest));
    }
}

#[cfg(target_os = "macos")]
static VERIFIED: Mutex<DigestCache> = Mutex::new(DigestCache(None));

pub(super) struct ExecutableProof {
    pub(super) sha256: String,
    #[cfg(target_os = "macos")]
    identity: FileIdentity,
}

pub(super) async fn attest(path: &Path) -> Option<ExecutableProof> {
    #[cfg(target_os = "macos")]
    let identity = FileIdentity::read(path)?;
    #[cfg(target_os = "macos")]
    if let Some(sha256) = VERIFIED.lock().ok()?.get(&identity) {
        return Some(ExecutableProof { sha256, identity });
    }

    #[cfg(target_os = "macos")]
    {
        let mut command = tokio::process::Command::new("/usr/bin/codesign");
        command.args(["--verify", "--strict"]).arg(path).kill_on_drop(true);
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), command.output())
            .await
            .ok()?
            .ok()?;
        if !result.status.success() {
            return None;
        }
    }

    let executable = PathBuf::from(path);
    let sha256 = tokio::task::spawn_blocking(move || {
        let bytes = std::fs::read(executable).ok()?;
        Some(
            Sha256::digest(bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
        )
    })
    .await
    .ok()??;

    #[cfg(target_os = "macos")]
    {
        if FileIdentity::read(path).as_ref() != Some(&identity) {
            return None;
        }
        VERIFIED.lock().ok()?.put(identity.clone(), sha256.clone());
    }

    Some(ExecutableProof {
        sha256,
        #[cfg(target_os = "macos")]
        identity,
    })
}

pub(super) fn unchanged(path: &Path, proof: &ExecutableProof) -> bool {
    #[cfg(target_os = "macos")]
    {
        FileIdentity::read(path).as_ref() == Some(&proof.identity)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, proof);
        true
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::{DigestCache, FileIdentity, attest, unchanged};
    use std::io::Write as _;
    use std::os::unix::fs::symlink;

    #[test]
    fn cached_digest_is_rejected_after_core_changes_or_is_replaced() -> std::io::Result<()> {
        let root = std::env::temp_dir().join(format!(
            "guard-core-identity-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root)?;
        let core = root.join("core");
        std::fs::write(&core, b"first")?;
        let original = FileIdentity::read(&core).unwrap();
        let mut cache = DigestCache::default();
        cache.put(original.clone(), "known digest".into());
        assert_eq!(
            cache.get(&FileIdentity::read(&core).unwrap()).as_deref(),
            Some("known digest")
        );

        std::fs::write(&core, b"other")?;
        assert_eq!(cache.get(&FileIdentity::read(&core).unwrap()), None);

        let replacement = root.join("replacement");
        std::fs::write(&replacement, b"third")?;
        std::fs::rename(&replacement, &core)?;
        assert_eq!(cache.get(&FileIdentity::read(&core).unwrap()), None);
        std::fs::remove_file(&core)?;
        symlink(&replacement, &core)?;
        assert!(FileIdentity::read(&core).is_none());
        std::fs::remove_dir_all(root)
    }

    #[tokio::test]
    async fn signed_core_is_rechecked_after_replacement_or_tampering() -> std::io::Result<()> {
        let root = std::env::temp_dir().join(format!("guard-attestation-{}", std::process::id()));
        std::fs::create_dir(&root)?;
        let core = root.join("core");
        std::fs::copy("/usr/bin/true", &core)?;
        let first = attest(&core).await.expect("signed executable");
        let repeated = attest(&core).await.expect("cached executable");
        assert_eq!(first.sha256, repeated.sha256);

        let replacement = root.join("replacement");
        std::fs::copy("/usr/bin/false", &replacement)?;
        std::fs::rename(&replacement, &core)?;
        assert!(!unchanged(&core, &first));
        let replaced = attest(&core).await.expect("signed replacement");
        assert_ne!(first.sha256, replaced.sha256);

        std::fs::OpenOptions::new()
            .append(true)
            .open(&core)?
            .write_all(b"tamper")?;
        assert!(!unchanged(&core, &replaced));
        assert!(attest(&core).await.is_none());
        std::fs::remove_dir_all(root)
    }
}
