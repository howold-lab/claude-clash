use std::{
    fs::File,
    os::fd::AsRawFd as _,
    time::{Duration, Instant},
};

pub(super) fn acquire(file: &File, limit: Duration) -> std::io::Result<()> {
    let deadline = Instant::now() + limit;
    loop {
        if unsafe { platform_lib::flock(file.as_raw_fd(), platform_lib::LOCK_EX | platform_lib::LOCK_NB) } == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::WouldBlock || Instant::now() >= deadline {
            return Err(error);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs::OpenOptions, sync::mpsc};

    #[test]
    fn waits_for_previous_service_to_release_the_lock() -> std::io::Result<()> {
        let path = std::env::temp_dir().join(format!("service-owner-lock-{}", std::process::id()));
        let original = OpenOptions::new().read(true).write(true).create_new(true).open(&path)?;
        acquire(&original, Duration::ZERO)?;
        let second = OpenOptions::new().read(true).write(true).open(&path)?;
        assert_eq!(
            acquire(&second, Duration::from_millis(100)).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let (sender, receiver) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            sender.send(acquire(&second, Duration::from_secs(2))).unwrap();
        });
        std::thread::sleep(Duration::from_millis(100));
        drop(original);
        receiver.recv_timeout(Duration::from_secs(2)).unwrap()?;
        worker.join().unwrap();
        std::fs::remove_file(path)
    }
}
