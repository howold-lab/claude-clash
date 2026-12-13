use crate::guard::{Guard, Kernel, Probe, State};
use std::{
    sync::mpsc,
    thread,
    time::{Duration, Instant, SystemTime},
};

pub trait MonitoredKernel: Kernel + Send + 'static {
    // Must probe the residential node itself, including its dialer chain, while
    // groups remain blocked. Delay alone must never be reported as verified IP.
    fn probe_residential(&mut self) -> Probe;
}

#[derive(Clone, Copy)]
pub enum Action {
    Status,
    Test,
    Enable(u64),
    Barrier,
    Stop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub state: State,
    pub generation: u64,
}

pub struct Monitor {
    sender: mpsc::Sender<(Action, mpsc::Sender<Snapshot>)>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Monitor {
    pub fn start(mut kernel: impl MonitoredKernel, interval: Duration) -> Result<Self, &'static str> {
        if interval.is_zero() {
            return Err("Monitor interval must be positive");
        }
        let (sender, receiver) = mpsc::channel::<(Action, mpsc::Sender<Snapshot>)>();
        let worker = thread::spawn(move || {
            let mut guard = Guard::default();
            guard.barrier(&mut kernel, false);
            let mut last = SystemTime::now();
            let mut due = Instant::now() + interval;
            loop {
                let request = receiver.recv_timeout(due.saturating_duration_since(Instant::now()));
                let now = SystemTime::now();
                if now
                    .duration_since(last)
                    .map_or(true, |gap| gap > interval.saturating_mul(3))
                {
                    guard.barrier(&mut kernel, false);
                }
                last = now;
                let action = match &request {
                    Ok((action, _)) => *action,
                    Err(mpsc::RecvTimeoutError::Timeout) => Action::Status,
                    Err(_) => Action::Stop,
                };
                if matches!(action, Action::Test) {
                    if let Some(ticket) = guard.begin_test() {
                        let result = kernel.probe_residential();
                        if SystemTime::now()
                            .duration_since(now)
                            .map_or(true, |gap| gap > interval.saturating_mul(3))
                        {
                            guard.barrier(&mut kernel, false);
                        } else {
                            guard.finish_test(&mut kernel, ticket, result);
                        }
                    }
                    due = Instant::now() + interval;
                }
                if Instant::now() >= due {
                    due = Instant::now() + interval;
                }
                match action {
                    Action::Test => {}
                    // This legacy monitor has no session/configuration-bound evidence producer.
                    // Enabling must go through Session's authorization gate instead.
                    Action::Enable(_) => guard.barrier(&mut kernel, true),
                    Action::Barrier | Action::Stop => guard.barrier(&mut kernel, false),
                    Action::Status => {}
                }
                if let Ok((_, reply)) = request {
                    let _ = reply.send(Snapshot {
                        state: guard.state,
                        generation: guard.generation,
                    });
                }
                if matches!(action, Action::Stop) {
                    break;
                }
            }
        });
        Ok(Self {
            sender,
            worker: Some(worker),
        })
    }

    pub fn request(&self, action: Action) -> Result<Snapshot, &'static str> {
        let (sender, receiver) = mpsc::channel();
        self.sender.send((action, sender)).map_err(|_| "Monitor stopped")?;
        receiver
            .recv_timeout(Duration::from_secs(10))
            .map_err(|_| "Control outcome unconfirmed")
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        let _ = self.request(Action::Stop);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
