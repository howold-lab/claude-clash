use anyhow::{Context as _, Result, bail, ensure};
use std::{
    fs::{File, OpenOptions},
    io::{Read as _, Write as _},
    os::unix::{ffi::OsStrExt as _, fs::OpenOptionsExt as _},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::io::unix::AsyncFd;

pub(super) struct Confirmation {
    decision: PathBuf,
    result: PathBuf,
    writer: File,
    reader: AsyncFd<File>,
    _decision_reader: File,
    _result_writer: File,
}
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    Kept,
    RolledBack,
    Unconfirmed,
}

fn fifo(path: &Path) -> Result<()> {
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    ensure!(
        unsafe { libc::mkfifo(path.as_ptr(), 0o600) } == 0,
        "创建断网保护确认通道失败：{}",
        std::io::Error::last_os_error()
    );
    Ok(())
}
fn open(path: &Path, write: bool) -> Result<File> {
    Ok(OpenOptions::new()
        .read(!write)
        .write(write)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?)
}
impl Confirmation {
    pub(super) fn new(dir: &Path) -> Result<Self> {
        let id = nanoid::nanoid!();
        let decision = dir.join(format!("decision-{id}"));
        let result = dir.join(format!("result-{id}"));
        let setup = (|| {
            fifo(&decision)?;
            fifo(&result)?;
            let decision_reader = open(&decision, false)?;
            let writer = open(&decision, true)?;
            let reader = open(&result, false)?;
            let result_writer = open(&result, true)?;
            Ok(Self {
                decision: decision.clone(),
                result: result.clone(),
                writer,
                reader: AsyncFd::new(reader)?,
                _decision_reader: decision_reader,
                _result_writer: result_writer,
            })
        })();
        if setup.is_err() {
            let _ = std::fs::remove_file(decision);
            let _ = std::fs::remove_file(result);
        }
        setup
    }

    pub(super) fn script(&self, rollback: &str, window: u64) -> String {
        let decision = super::quote(&self.decision.to_string_lossy());
        let result = super::quote(&self.result.to_string_lossy());
        format!(
            r#"(
            rollback() {{ {rollback}; }}
            trap 'rollback' 0
            trap 'exit 1' HUP INT TERM
            exec 3<{decision} 4>{result} || exit 1
            ( trap - 0 HUP INT TERM; sleep {window}; printf 'rollback\n' > {decision} ) &
            watchdog=$!
            if IFS= read -r choice <&3 && [ "$choice" = keep ]; then
                kill "$watchdog" >/dev/null 2>&1
                printf 'kept\n' >&4 || exit 1
                trap - 0 HUP INT TERM
            else
                kill "$watchdog" >/dev/null 2>&1
                if rollback; then
                    printf 'rolled_back\n' >&4
                    trap - 0 HUP INT TERM
                else
                    printf 'unconfirmed\n' >&4
                fi
            fi
        ) >/dev/null 2>&1 &"#
        )
    }

    pub(super) async fn finish(&mut self, keep: bool) -> Result<Outcome> {
        self.writer.write_all(if keep { b"keep\n" } else { b"rollback\n" })?;
        tokio::time::timeout(Duration::from_secs(10), self.receipt())
            .await
            .context("断网保护撤销或保留结果未确认")?
    }
    async fn receipt(&self) -> Result<Outcome> {
        let mut bytes = Vec::new();
        loop {
            let mut ready = self.reader.readable().await?;
            let mut buf = [0u8; 64];
            match ready.try_io(|inner| inner.get_ref().read(&mut buf)) {
                Ok(Ok(0)) => bail!("断网保护确认通道已关闭"),
                Ok(Ok(n)) => {
                    bytes.extend_from_slice(&buf[..n]);
                    if bytes.contains(&b'\n') {
                        return match bytes.as_slice() {
                            b"kept\n" => Ok(Outcome::Kept),
                            b"rolled_back\n" => Ok(Outcome::RolledBack),
                            _ => Ok(Outcome::Unconfirmed),
                        };
                    }
                    ensure!(bytes.len() < 64, "无效的断网保护确认结果");
                }
                Ok(Err(error)) => return Err(error.into()),
                Err(_) => {}
            }
        }
    }
}
impl Drop for Confirmation {
    fn drop(&mut self) {
        let _ = self.writer.write_all(b"rollback\n");
        let _ = std::fs::remove_file(&self.decision);
        let _ = std::fs::remove_file(&self.result);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("ts-clash-confirm-{}", nanoid::nanoid!()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn failure_rolls_back_immediately_without_waiting_for_the_watchdog() {
        let dir = TestDir::new();
        let mut confirmation = Confirmation::new(dir.path()).unwrap();
        let marker = dir.path().join("rolled-back");
        let rollback = format!("touch {}", super::super::quote(&marker.to_string_lossy()));
        assert!(
            std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(confirmation.script(&rollback, 60))
                .status()
                .unwrap()
                .success()
        );
        let result = tokio::time::timeout(Duration::from_secs(2), confirmation.finish(false))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result, Outcome::RolledBack);
        assert!(marker.exists());
    }

    #[tokio::test]
    async fn only_explicit_confirmation_keeps_rules_and_failed_rollback_is_not_success() {
        for (keep, rollback, expected) in [(true, "exit 91", Outcome::Kept), (false, "false", Outcome::Unconfirmed)] {
            let dir = TestDir::new();
            let mut confirmation = Confirmation::new(dir.path()).unwrap();
            assert!(
                std::process::Command::new("/bin/sh")
                    .arg("-c")
                    .arg(confirmation.script(rollback, 60))
                    .status()
                    .unwrap()
                    .success()
            );
            assert_eq!(confirmation.finish(keep).await.unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn watchdog_rolls_back_without_an_application_decision() {
        let dir = TestDir::new();
        let confirmation = Confirmation::new(dir.path()).unwrap();
        let marker = dir.path().join("watchdog-rollback");
        let rollback = format!("touch {}", super::super::quote(&marker.to_string_lossy()));
        assert!(
            std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(confirmation.script(&rollback, 0))
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), confirmation.receipt())
                .await
                .unwrap()
                .unwrap(),
            Outcome::RolledBack
        );
        assert!(marker.exists());
    }
}
