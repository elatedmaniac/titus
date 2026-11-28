//! The shadow follower (`CONTROL_TICKET_STORE=shadow`): while SQLite is the ticket store,
//! keep `tickets-db` at the same head (docs/ticket-storage-roadmap.md, phase 4).
//!
//! It copies with the importer's step (`pg_import::copy_new`): each new event is appended
//! through the PostgreSQL backend, which applies it to its ticket and computes its hash
//! again, and is kept only if that hash is the one SQLite stored. So every event that
//! arrives proves the two backends still build the same chain. When they do not, it
//! counts a mismatch and stops; it never repairs, and nothing it does can fail a request.
//!
//! It runs on its own thread, because the PostgreSQL client is the blocking one. A ticket
//! write wakes it; it also looks every few seconds, for events written by something else.
use super::backend::Backend;
use super::pg::{Pg, PgConfig, Refused};
use super::pg_import::{Copied, Cursor, copy_new};
use super::sqlite::Sqlite;
use super::store::WorkResult;
use crate::metrics::{self, Stage};
use std::path::PathBuf;
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How long it sleeps when nothing wakes it.
const IDLE: Duration = Duration::from_secs(5);
/// The longest it sleeps between attempts while a store cannot be reached.
const SLOWEST: Duration = Duration::from_secs(60);

/// Who is the ticket store (`CONTROL_TICKET_STORE`). SQLite is, in both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Sqlite,
    Shadow,
}

impl Mode {
    /// Unset means `sqlite`. Anything else unknown is `None`, for the caller to refuse.
    pub fn parse(value: Option<&str>) -> Option<Self> {
        match value {
            None | Some("sqlite") => Some(Self::Sqlite),
            Some("shadow") => Some(Self::Shadow),
            Some(_) => None,
        }
    }
}

/// Writes waiting for the follower to look.
struct Signal {
    /// When the oldest write it has not looked at yet was answered.
    woken: Mutex<Option<Instant>>,
    bell: Condvar,
}

impl Signal {
    const fn new() -> Self {
        Self {
            woken: Mutex::new(None),
            bell: Condvar::new(),
        }
    }

    fn wake(&self) {
        let mut woken = self.woken.lock().unwrap_or_else(PoisonError::into_inner);
        woken.get_or_insert_with(Instant::now);
        self.bell.notify_one();
    }

    /// Sleep until a write wakes the follower or `idle` passes. Returns when the oldest
    /// write since the last call was answered, if there was one.
    fn wait(&self, idle: Duration) -> Option<Instant> {
        let woken = self.woken.lock().unwrap_or_else(PoisonError::into_inner);
        let (mut woken, _) = self
            .bell
            .wait_timeout_while(woken, idle, |w| w.is_none())
            .unwrap_or_else(PoisonError::into_inner);
        woken.take()
    }
}

static WRITES: Signal = Signal::new();

/// Tell the follower a ticket write was just committed. Costs a lock and a notify, and
/// does nothing more when no follower is running.
pub fn wake() {
    WRITES.wake();
}

pub struct Follower {
    db: PathBuf,
    config: Box<dyn Fn() -> WorkResult<PgConfig> + Send>,
    idle: Duration,
}

impl Follower {
    /// Follow the SQLite store at `db` into `tickets-db` as `tickets_app`.
    pub fn new(db: PathBuf) -> Self {
        Self {
            db,
            config: Box::new(PgConfig::app),
            idle: IDLE,
        }
    }

    /// Connect somewhere else (the contract suite's scratch server).
    pub fn with_config(
        mut self,
        config: impl Fn() -> WorkResult<PgConfig> + Send + 'static,
    ) -> Self {
        self.config = Box::new(config);
        self
    }

    pub fn with_idle(mut self, idle: Duration) -> Self {
        self.idle = idle;
        self
    }

    /// Start following. The thread ends only when the stores are found to differ.
    pub fn spawn(self) -> std::io::Result<std::thread::JoinHandle<()>> {
        std::thread::Builder::new()
            .name("ticket-shadow".into())
            .spawn(move || self.run())
    }

    fn run(self) {
        let mut stores: Option<(Sqlite, Pg)> = None;
        let mut cursor = Cursor::default();
        let mut state = "";
        let mut sleep = self.idle;
        // The first pass does not wait: whatever SQLite holds that tickets-db lacks is
        // copied at start.
        let mut asked: Option<Instant> = None;
        loop {
            let (now, behind) = match self.pass(&mut stores, &mut cursor) {
                Ok((copied, behind)) => {
                    if let Some(asked) = asked
                        && copied.events > 0
                    {
                        metrics::observe_micros(
                            Stage::TicketShadowLag,
                            crate::safe::micros(asked.elapsed()),
                        );
                    }
                    sleep = self.idle;
                    ("following", behind)
                }
                Err(Refused::Store(why)) => {
                    // The connection may be the thing that failed: open both again.
                    stores = None;
                    if state != "unavailable" {
                        eprintln!("ticket shadow: cannot follow, will keep trying: {why}");
                    }
                    let behind = self.behind_without_target();
                    sleep = (sleep * 2).min(SLOWEST.max(self.idle));
                    ("unavailable", behind)
                }
                Err(Refused::Diverged(why)) => {
                    metrics::ticket_shadow_mismatch();
                    metrics::set_ticket_shadow("halted", self.behind_without_target());
                    eprintln!("ticket shadow: stopped, SQLite and tickets-db differ: {why}");
                    return;
                }
            };
            if state != now && now == "following" {
                eprintln!("ticket shadow: following");
            }
            state = now;
            metrics::set_ticket_shadow(state, behind);
            asked = WRITES.wait(sleep);
        }
    }

    /// Copy what is new. Returns what was copied and how many events tickets-db is still
    /// behind (more than zero only when a write landed during the copy).
    fn pass(
        &self,
        stores: &mut Option<(Sqlite, Pg)>,
        cursor: &mut Cursor,
    ) -> Result<(Copied, u64), Refused> {
        let unreachable = |what: &'static str| move |e| Refused::Store(format!("{what}: {e:?}"));
        if stores.is_none() {
            let source = Sqlite::open_read_only(&self.db).map_err(unreachable("SQLite"))?;
            let target = (self.config)()
                .and_then(|config| Pg::open(&config))
                .map_err(unreachable("tickets-db"))?;
            *stores = Some((source, target));
        }
        let Some((source, target)) = stores else {
            return Err(Refused::Store("no stores".into()));
        };
        let mut copied = Copied::default();
        copy_new(source, target, cursor, &mut copied)?;
        let ahead = source.head().map_err(unreachable("SQLite head"))?.0;
        let here = target.head().map_err(unreachable("tickets-db head"))?.0;
        Ok((copied, u64::try_from(ahead - here).unwrap_or(0)))
    }

    /// How many events SQLite holds, when tickets-db cannot say how many it has: the
    /// most it can be behind. Zero when SQLite cannot be read either.
    fn behind_without_target(&self) -> u64 {
        Sqlite::open_read_only(&self.db)
            .and_then(|source| source.head())
            .map_or(0, |(events, _)| u64::try_from(events).unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gate_names_a_mode_or_is_refused() {
        assert_eq!(Mode::parse(None), Some(Mode::Sqlite));
        assert_eq!(Mode::parse(Some("sqlite")), Some(Mode::Sqlite));
        assert_eq!(Mode::parse(Some("shadow")), Some(Mode::Shadow));
        // `postgres` is the cutover's value; this build cannot serve from it.
        for unknown in ["postgres", "", "Shadow", "true"] {
            assert_eq!(Mode::parse(Some(unknown)), None, "{unknown:?}");
        }
    }

    #[test]
    fn a_wake_is_kept_until_the_follower_looks() {
        let writes = Signal::new();
        // Nothing yet: the wait runs out.
        assert!(writes.wait(Duration::from_millis(1)).is_none());
        // Two writes before it looks: it is told when the first was answered.
        let before = Instant::now();
        writes.wake();
        std::thread::sleep(Duration::from_millis(5));
        writes.wake();
        let asked = writes.wait(Duration::from_secs(5)).unwrap();
        assert!(asked >= before && asked.elapsed() >= Duration::from_millis(5));
        assert!(writes.wait(Duration::from_millis(1)).is_none());
    }
}
