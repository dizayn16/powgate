//! The lists of suspects (`suspects` in docs/CONFIG.md, PROTOCOL.md §7.4): who is on one, and
//! how the lists get here from their files.
//!
//! # A request
//!
//! [`Suspects::find`] asks every list, because each of them counts its requests. That takes
//! one hash probe for each prefix length in a list ([`PrefixSet`]) and allocates nothing. A
//! request never waits for a list that is being read: the thread of the list reads, checks and
//! indexes the new networks first, and holds the lock only to put them in the place of the old
//! ones, all of them at once.
//!
//! # The files
//!
//! Somebody else renews them. powgate looks at each file every [`LOOK_PERIOD`], and reads it if
//! it is another one and is complete ([`is_due`]). If it is missing then, or is no list, what
//! was read before stays in use.
//!
//! Every list has a thread of its own for that. A file system can take any length of time, or
//! never answer, and this way it holds up that one list: not the runtime's threads, which serve
//! the requests, not the engines' ticks, and no other list. Nor does it hold up the end:
//! nobody waits for these threads.

use std::fs::{File, Metadata};
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::oneshot;

use super::metrics::{Counters, SuspectRequest};
use super::netset::PrefixSet;
use super::outlive;
use super::visitor::is_public;
use crate::adaptive::Requirement;
use crate::clientip::IpSet;
use crate::config::{MAX_SUSPECT_LISTS, SuspectListConfig, SuspectsConfig};
use crate::network_list::{self, ListError, NetworkList, networks};
use crate::policy::Decision;

/// Time between two looks at a file. The first one that comes after a change notices it, and
/// the next one reads the file.
pub(crate) const LOOK_PERIOD: Duration = Duration::from_secs(2);

/// How long powgate waits at its start until the lists have been read. Usually that takes no
/// time. If a file system does not answer, visitors must not wait for it.
pub(crate) const FIRST_LOOK_TIME: Duration = Duration::from_secs(5);

/// The lists, and what every client on one of them has to prove.
pub(crate) struct Suspects {
    requirement: Requirement,
    /// In the order of the configuration, at most [`MAX_SUSPECT_LISTS`].
    lists: Vec<Arc<List>>,
}

/// One bit for each list.
type Lists = u8;
const _: () = assert!(MAX_SUSPECT_LISTS <= Lists::BITS as usize);

impl Suspects {
    /// The lists of `config`, which are empty until their files have been read ([`Watches`]).
    pub(crate) fn new(config: &SuspectsConfig) -> Suspects {
        let lists = config.lists.iter().take(MAX_SUSPECT_LISTS);
        Suspects {
            requirement: Requirement {
                level: 1,
                bits: config.bits,
            },
            lists: lists.map(|list| Arc::new(List::new(list))).collect(),
        }
    }

    /// What there is against the client with this address; `None` if it is on no list. One that
    /// is not public is on none, whatever the lists say: some contain private networks, but a
    /// monitoring system in the local network is no suspect.
    pub(crate) fn find(&self, ip: IpAddr) -> Option<Suspicion<'_>> {
        if !is_public(ip) {
            return None;
        }
        let on = self
            .each()
            .filter(|(list, _)| list.contains(ip))
            .fold(0, |on, (_, bit)| on | bit);
        (on != 0).then_some(Suspicion { suspects: self, on })
    }

    pub(crate) fn lists(&self) -> impl Iterator<Item = &List> {
        self.lists.iter().map(Arc::as_ref)
    }

    /// Every list with its bit.
    fn each(&self) -> impl Iterator<Item = (&List, Lists)> {
        self.lists().zip((0..Lists::BITS).map(|list| 1 << list))
    }
}

/// The lists that a client is on: at least one.
pub(crate) struct Suspicion<'a> {
    suspects: &'a Suspects,
    on: Lists,
}

impl Suspicion<'_> {
    /// What a request of the client has to prove, however low the levels are.
    pub(crate) fn requirement(&self) -> Requirement {
        self.suspects.requirement
    }

    /// Counts a request of the client with every list that it is on. `decision` is the one of
    /// the gate, also if mode `observe` does not carry it out.
    pub(crate) fn count(&self, decision: Decision) {
        let kind = match decision {
            Decision::RateLimitToken { .. } => SuspectRequest::Verified,
            Decision::Challenge { .. } => SuspectRequest::Navigation,
            Decision::TooManyRequests => SuspectRequest::Other,
            // Never for a suspect: rows 1 to 4 of §7.4.
            Decision::Pass | Decision::RateLimitIp { .. } => return,
        };
        for (list, bit) in self.suspects.each() {
            if self.on & bit != 0 {
                list.requests.add(kind);
            }
        }
    }
}

/// One list.
pub(crate) struct List {
    pub(crate) name: String,
    file: PathBuf,
    /// Only locked for a look-up, or to exchange the networks for others.
    current: RwLock<Current>,
    /// Why the file is not in use, if something is wrong with it.
    problem: Mutex<Option<String>>,
    /// The requests of clients on this list.
    pub(crate) requests: Counters<SuspectRequest>,
}

/// The networks that are in use.
#[derive(Default)]
struct Current {
    networks: PrefixSet,
    count: usize,
    /// When their file was modified, in unix seconds; `None` as long as none has been read.
    updated: Option<u64>,
}

/// What `/status` and `/metrics` show of a list.
pub(crate) struct ListStatus {
    pub(crate) networks: usize,
    /// See [`Current::updated`].
    pub(crate) updated: Option<u64>,
    pub(crate) problem: Option<String>,
}

impl List {
    fn new(config: &SuspectListConfig) -> List {
        List {
            name: config.name.clone(),
            file: config.file.clone(),
            current: RwLock::default(),
            problem: Mutex::default(),
            requests: Counters::new(),
        }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        // No state in here is ever half done, so a poisoned lock is as good as any other.
        let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
        current.networks.contains(ip)
    }

    pub(crate) fn status(&self) -> ListStatus {
        let (networks, updated) = {
            let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
            (current.count, current.updated)
        };
        let problem = self.problem.lock().unwrap_or_else(PoisonError::into_inner);
        let unread = || format!("{} has not been read yet", self.file.display());
        ListStatus {
            networks,
            updated,
            problem: problem.clone().or_else(|| updated.is_none().then(unread)),
        }
    }

    /// Looks at the file. If something is to be done about it ([`is_due`]), has it `read` and
    /// takes the list over, or says what is wrong.
    fn look(&self, looks: &mut Looks, read: impl FnOnce(&File) -> Result<NetworkList, ListError>) {
        let opened = File::open(&self.file).and_then(|file| {
            let version = Version::of(&file.metadata()?);
            Ok((file, version))
        });
        let seen = match &opened {
            Ok((_, version)) => Seen::Version(*version),
            Err(error) => Seen::Nothing(error.kind()),
        };
        if !is_due(seen, looks.last.replace(seen), looks.dealt_with) {
            return;
        }
        // First of all, so that a file on which this thread panics is not read again.
        looks.dealt_with = Some(seen);
        let (file, version) = match opened {
            Ok(opened) => opened,
            Err(error) => {
                self.complain(&error.into());
                return;
            }
        };
        let list = read(&file);
        let after = file.metadata().map(|metadata| Version::of(&metadata));
        if !after.is_ok_and(|after| after == version) {
            // Somebody is still writing to it, so this may be a half of it.
            looks.dealt_with = None;
            return;
        }
        match list {
            Ok(list) => self.take_over(list, version),
            Err(error) => {
                if let ListError::Io(_) = error {
                    // Not because of what is in the file. The next look may have more luck.
                    looks.dealt_with = None;
                }
                self.complain(&error);
            }
        }
    }

    /// Puts `list` in the place of the networks that are in use.
    fn take_over(&self, list: NetworkList, version: Version) {
        let warning = list.warning();
        let count = list.networks.len();
        let new = Current {
            networks: PrefixSet::new(&IpSet::new(list.networks)),
            count,
            updated: Some(version.unix_secs()),
        };
        let old = std::mem::replace(
            &mut *self.current.write().unwrap_or_else(PoisonError::into_inner),
            new,
        );
        let mut problem = self.problem.lock().unwrap_or_else(PoisonError::into_inner);
        let what = match (problem.take(), old.updated) {
            (Some(_), Some(_)) => "the file is good again, ",
            (Some(_), None) => "now there is a good file, ",
            (None, Some(_)) => "renewed, ",
            (None, None) => "",
        };
        drop(problem);
        // It can be large, which is why nobody waits while it is freed.
        drop(old);
        tracing::info!("list of suspects {}: {what}{}", self.name, networks(count));
        if let Some(warning) = warning {
            tracing::warn!("list of suspects {}: {warning}", self.name);
        }
    }

    /// Says why the file is not taken over.
    fn complain(&self, error: &ListError) {
        let text = format!("{}: {error}", self.file.display());
        let mut problem = self.problem.lock().unwrap_or_else(PoisonError::into_inner);
        let known = problem.as_ref() == Some(&text);
        *problem = Some(text.clone());
        drop(problem);
        // What cannot be read is tried again and again, and that need not be said each time.
        if known && matches!(error, ListError::Io(_)) {
            return;
        }
        let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
        let (count, updated) = (current.count, current.updated);
        drop(current);
        let until_then = match updated {
            Some(_) => format!("the list from before stays in use, {}", networks(count)),
            None => "the list is empty until there is a good file".to_owned(),
        };
        tracing::warn!("list of suspects {}: {text}; {until_then}", self.name);
    }
}

/// What tells one version of a file from another. Time and size are not enough: a file that
/// takes the place of another one can have the same. All of it comes from the open file, whose
/// path may already lead to the next one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Version {
    /// `None` if the system does not know.
    modified: Option<SystemTime>,
    size: u64,
    #[cfg(unix)]
    device_and_inode: (u64, u64),
}

impl Version {
    fn of(metadata: &Metadata) -> Version {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt as _;
        Version {
            modified: metadata.modified().ok(),
            size: metadata.len(),
            #[cfg(unix)]
            device_and_inode: (metadata.dev(), metadata.ino()),
        }
    }

    /// The modification time in unix seconds, 0 if there is none after 1970.
    fn unix_secs(&self) -> u64 {
        self.modified
            .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |since| since.as_secs())
    }
}

/// What a look at a file has seen: this version of it, or that there is none to be had.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seen {
    Version(Version),
    Nothing(io::ErrorKind),
}

/// What is known from earlier looks at a file.
#[derive(Debug, Default)]
struct Looks {
    /// What the last look has seen.
    last: Option<Seen>,
    /// What powgate has read last, or complained about.
    dealt_with: Option<Seen>,
}

/// Whether something is to be done about what a look at a file has `seen`: if it is not what
/// powgate has already `dealt_with`, and if the `last` look has seen the same. Until then it
/// may be a download that is still being written, or the moment between two files. Only the
/// first look of all has nothing to wait for: there is no older list that could stay in use.
fn is_due(seen: Seen, last: Option<Seen>, dealt_with: Option<Seen>) -> bool {
    last.is_none_or(|last| seen == last && dealt_with != Some(seen))
}

/// The threads that look at the files, until this is dropped. One that is waiting for a file
/// system then ends when that answers, or with the process.
pub(crate) struct Watches(Vec<Watch>);

struct Watch {
    list: Arc<List>,
    /// Nothing is sent: the other end is dropped when the first look is over.
    first_look: oneshot::Receiver<()>,
    /// Nor here: the thread ends when this is dropped.
    _end: Sender<()>,
}

impl Watches {
    /// Starts a thread for each list, which looks at its file at once and then every `period`.
    pub(crate) fn start(suspects: Option<&Suspects>, period: Duration) -> io::Result<Watches> {
        let watch = |list: &Arc<List>| {
            let (looking, first_look) = oneshot::channel();
            let mut looking = Some(looking);
            let mut looks = Looks::default();
            let watched = Arc::clone(list);
            let what = format!("the look at the list of suspects {}", list.name);
            let end = every(period, what, move || {
                let _first = looking.take();
                watched.look(&mut looks, network_list::read_file);
            })?;
            Ok(Watch {
                list: Arc::clone(list),
                first_look,
                _end: end,
            })
        };
        let lists = suspects.iter().flat_map(|suspects| &suspects.lists);
        Ok(Watches(lists.map(watch).collect::<io::Result<_>>()?))
    }

    /// Waits until powgate has looked at every file, but no longer than `limit`.
    pub(crate) async fn first_looks(&mut self, limit: Duration) {
        let deadline = tokio::time::Instant::now() + limit;
        for watch in &mut self.0 {
            let look = tokio::time::timeout_at(deadline, &mut watch.first_look);
            if look.await.is_err() {
                tracing::warn!(
                    "list of suspects {}: it takes long to read {}; the list is empty until \
                     that is done",
                    watch.list.name,
                    watch.list.file.display()
                );
            }
        }
    }
}

/// Starts a thread that does `job` at once, and again `period` after it was done, until the
/// returned sender is dropped. If the job panics, the log says that `what` failed.
fn every(
    period: Duration,
    what: String,
    mut job: impl FnMut() + Send + 'static,
) -> io::Result<Sender<()>> {
    let (end, ended) = channel();
    std::thread::Builder::new()
        .name("powgate-list".to_owned())
        .spawn(move || {
            loop {
                outlive(&mut job, |panic| format!("{what} failed (panic: {panic})"));
                match ended.recv_timeout(period) {
                    Err(RecvTimeoutError::Timeout) => {}
                    Ok(()) | Err(RecvTimeoutError::Disconnected) => return,
                }
            }
        })?;
    Ok(end)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::path::Path;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Instant;

    use proptest::prelude::*;

    use super::*;
    use crate::server::metrics::Label as _;

    /// A directory of its own for a test, removed on drop.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let name = format!("powgate-suspects-{}-{name}", std::process::id());
            let dir = std::env::temp_dir().join(name);
            std::fs::create_dir_all(&dir).unwrap();
            Dir(dir)
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }

        /// Puts a complete file into its place, as the documentation says.
        fn put(&self, name: &str, text: &str) {
            let new = self.path("new");
            std::fs::write(&new, text).unwrap();
            std::fs::rename(&new, self.path(name)).unwrap();
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn list(name: &str, file: PathBuf) -> SuspectListConfig {
        SuspectListConfig {
            name: name.to_owned(),
            file,
        }
    }

    fn suspects(lists: Vec<SuspectListConfig>) -> Suspects {
        Suspects::new(&SuspectsConfig { bits: 9, lists })
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// What `job` logs on this thread: level and text of every line.
    fn log_of(job: impl FnOnce()) -> Vec<String> {
        #[derive(Clone, Default)]
        struct Lines(Arc<Mutex<Vec<u8>>>);
        impl io::Write for Lines {
            fn write(&mut self, line: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().write(line)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let lines = Lines::default();
        let writer = lines.clone();
        let log = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .without_time()
            .with_target(false)
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(log, job);
        let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
        text.lines().map(|line| line.trim().to_owned()).collect()
    }

    /// A list and what powgate knows of its file, one look at a time.
    struct Looking {
        list: List,
        looks: Looks,
    }

    impl Looking {
        fn at(file: PathBuf) -> Looking {
            Looking {
                list: List::new(&list("a", file)),
                looks: Looks::default(),
            }
        }

        /// The log of one look.
        fn look(&mut self) -> Vec<String> {
            self.look_with(network_list::read_file)
        }

        fn look_with(
            &mut self,
            read: impl FnOnce(&File) -> Result<NetworkList, ListError>,
        ) -> Vec<String> {
            log_of(|| self.list.look(&mut self.looks, read))
        }

        /// Asserts that the next look only notices that something is different, that the one
        /// after it logs `expected`, and that nothing happens any more after that.
        #[track_caller]
        fn assert_second_look(&mut self, expected: &[String]) {
            assert_eq!(self.look(), [""; 0], "the first look after a change");
            assert_eq!(self.look(), expected);
            for _ in 0..3 {
                assert_eq!(self.look(), [""; 0], "nothing is new");
            }
        }

        /// The last part of those of 192.0.2.0/24 that are on the list.
        fn networks(&self) -> Vec<u8> {
            let on = |n: &u8| self.list.contains(IpAddr::from([192, 0, 2, *n]));
            (0..=u8::MAX).filter(on).collect()
        }
    }

    #[test]
    fn a_list_follows_its_file() {
        let dir = Dir::new("follows");
        let file = dir.path("list.txt");
        let shown = file.display().to_string();
        let info = |text: &str| format!("INFO list of suspects a: {text}");
        let warn = |text: &str| format!("WARN list of suspects a: {text}");
        let mut a = Looking::at(file.clone());
        let status = a.list.status();
        assert_eq!((status.networks, status.updated), (0, None));
        assert_eq!(
            status.problem,
            Some(format!("{shown} has not been read yet"))
        );

        // The cron job has not run yet. That is said once, and at once.
        let missing = a.look();
        assert_eq!(missing.len(), 1);
        let start = warn(&format!("{shown}: cannot be read: "));
        assert!(missing[0].starts_with(&start), "{missing:?}");
        let end = "; the list is empty until there is a good file";
        assert!(missing[0].ends_with(end), "{missing:?}");
        for _ in 0..3 {
            assert_eq!(a.look(), [""; 0]);
        }
        let status = a.list.status();
        assert_eq!((status.networks, status.updated), (0, None));
        assert!(status.problem.unwrap().contains("cannot be read: "));

        // The file is there, and then a new one takes its place, as a whole.
        dir.put("list.txt", "192.0.2.1\n");
        a.assert_second_look(&[info("now there is a good file, 1 network")]);
        assert_eq!(a.networks(), [1]);
        dir.put("list.txt", "192.0.2.2\n192.0.2.4/31\n192.0.2.3\n");
        assert_eq!(a.look(), [""; 0]);
        assert_eq!(a.networks(), [1], "the old list until the new one is read");
        assert_eq!(a.look(), [info("renewed, 3 networks")]);
        assert_eq!(a.networks(), [2, 3, 4, 5]);
        let status = a.list.status();
        let modified = std::fs::metadata(&file).unwrap().modified().unwrap();
        let modified = modified.duration_since(UNIX_EPOCH).unwrap().as_secs();
        assert_eq!((status.networks, status.updated), (3, Some(modified)));
        assert_eq!(status.problem, None);

        // Files that are no list: each is one warning, and the list stays.
        let kept = "; the list from before stays in use, 3 networks";
        let page = "line 1 is neither an IP address nor a network in CIDR notation";
        for (text, problem) in [
            ("<html>", page),
            ("<html><p>", page),
            ("", "contains no network"),
            ("192.0.2.9\nx\n", &page.replace('1', "2")),
        ] {
            dir.put("list.txt", text);
            let problem = format!("{shown}: {problem}");
            a.assert_second_look(&[warn(&format!("{problem}{kept}"))]);
            assert_eq!(a.networks(), [2, 3, 4, 5], "{text:?}");
            let status = a.list.status();
            assert_eq!((status.networks, status.updated), (3, Some(modified)));
            assert_eq!(status.problem, Some(problem));
        }
        // And so does it if there is no file any more.
        std::fs::remove_file(&file).unwrap();
        assert_eq!(a.look(), [""; 0]);
        let missing = a.look();
        assert!(missing[0].starts_with(&start) && missing[0].ends_with(kept));
        assert_eq!(a.networks(), [2, 3, 4, 5]);

        dir.put("list.txt", "192.0.2.7\n0.0.0.0/0\n::/0\n");
        a.assert_second_look(&[
            info("the file is good again, 1 network"),
            warn("networks left out because they are wider than /8 (IPv4) or /16 (IPv6): 2"),
        ]);
        assert_eq!(a.networks(), [7]);
        assert_eq!(a.list.status().problem, None);
    }

    /// A list that is there from the start is in use after the first look.
    #[test]
    fn the_first_look_does_not_wait() {
        let dir = Dir::new("first");
        dir.put("list.txt", "192.0.2.1\n192.0.2.2\n");
        let mut a = Looking::at(dir.path("list.txt"));
        assert_eq!(a.look(), ["INFO list of suspects a: 2 networks"]);
        assert_eq!(a.networks(), [1, 2]);
        for _ in 0..3 {
            assert_eq!(a.look(), [""; 0]);
        }
        // Gone for a moment, and back again: nothing has happened.
        std::fs::rename(dir.path("list.txt"), dir.path("aside")).unwrap();
        assert_eq!(a.look(), [""; 0]);
        std::fs::rename(dir.path("aside"), dir.path("list.txt")).unwrap();
        for _ in 0..3 {
            assert_eq!(a.look(), [""; 0]);
        }
    }

    #[test]
    fn a_file_that_is_still_being_written_is_not_read() {
        let dir = Dir::new("written");
        let mut file = File::create(dir.path("list.txt")).unwrap();
        writeln!(file, "192.0.2.1").unwrap();
        let mut a = Looking::at(dir.path("list.txt"));
        a.look();
        for n in 2..=6 {
            writeln!(file, "192.0.2.{n}").unwrap();
            assert_eq!(a.look(), [""; 0]);
            assert_eq!(a.networks(), [1]);
        }
        assert_eq!(a.look(), ["INFO list of suspects a: renewed, 6 networks"]);
    }

    #[test]
    fn what_changes_while_it_is_being_read_is_not_used() {
        let dir = Dir::new("changes");
        dir.put("list.txt", "192.0.2.1\n");
        let mut a = Looking::at(dir.path("list.txt"));
        a.look();
        let mut file = File::options()
            .append(true)
            .open(dir.path("list.txt"))
            .unwrap();
        // What is there when powgate reads it, and what is written just then: first it looks
        // like a list, then like something else.
        for (there, meanwhile) in [("192.0.2.2\n", "# more\n"), ("192.0", ".2.3\n")] {
            write!(file, "{there}").unwrap();
            assert_eq!(a.look(), [""; 0]);
            let read = |open: &File| {
                let list = network_list::read_file(open);
                write!(file, "{meanwhile}").unwrap();
                list
            };
            assert_eq!(a.look_with(read), [""; 0], "{there:?}");
            assert_eq!(a.networks(), [1]);
            assert_eq!(a.list.status().problem, None);
        }
        a.assert_second_look(&["INFO list of suspects a: renewed, 3 networks".to_owned()]);
    }

    /// `mv` may put a newer file into the place of the one that is being read. What powgate has
    /// open is complete all the same: it is used, and the newer file follows.
    #[test]
    fn a_file_that_is_replaced_while_it_is_being_read_is_used() {
        let dir = Dir::new("replaced");
        dir.put("list.txt", "192.0.2.1\n");
        let mut a = Looking::at(dir.path("list.txt"));
        a.look();
        dir.put("list.txt", "192.0.2.2\n");
        assert_eq!(a.look(), [""; 0]);
        let read = |open: &File| {
            dir.put("list.txt", "192.0.2.3\n192.0.2.4\n");
            network_list::read_file(open)
        };
        assert_eq!(
            a.look_with(read),
            ["INFO list of suspects a: renewed, 1 network"]
        );
        assert_eq!(a.networks(), [2]);
        a.assert_second_look(&["INFO list of suspects a: renewed, 2 networks".to_owned()]);
        assert_eq!(a.networks(), [3, 4]);
    }

    /// Neither a request nor `/status` waits for a list that is being read, however long that
    /// takes: until then the old one is in use.
    #[test]
    fn nothing_is_locked_while_a_file_is_read() {
        let dir = Dir::new("unlocked");
        dir.put("list.txt", "192.0.2.1");
        let list = List::new(&list("a", dir.path("list.txt")));
        let mut looks = Looks::default();
        list.look(&mut looks, network_list::read_file);
        dir.put("list.txt", "192.0.2.2");
        list.look(&mut looks, |_| unreachable!("not yet"));
        let mut read = false;
        list.look(&mut looks, |file| {
            read = true;
            let current = list.current.try_read().unwrap();
            assert!(current.networks.contains(ip("192.0.2.1")));
            assert!(list.problem.try_lock().is_ok());
            network_list::read_file(file)
        });
        assert!(read);
        assert!(!list.contains(ip("192.0.2.1")) && list.contains(ip("192.0.2.2")));
    }

    #[test]
    fn what_cannot_be_read_is_tried_again_and_complained_about_once() {
        let dir = Dir::new("unreadable");
        dir.put("list.txt", "192.0.2.1\n");
        let path = dir.path("list.txt");
        let mut a = Looking::at(path.clone());
        let fails = |_: &File| Err(ListError::Io(io::Error::other("no answer")));
        let expected = format!(
            "WARN list of suspects a: {}: cannot be read: no answer; the list is empty until \
             there is a good file",
            path.display()
        );
        assert_eq!(a.look_with(fails), [expected]);
        for _ in 0..3 {
            assert_eq!(a.look_with(fails), [""; 0]);
        }
        // The same file, without waiting for another one.
        assert_eq!(
            a.look(),
            ["INFO list of suspects a: now there is a good file, 1 network"]
        );
        // What powgate panics about is not read again.
        dir.put("list.txt", "192.0.2.2\n");
        assert_eq!(a.look(), [""; 0]);
        let panics = |_: &File| panic!("on purpose");
        let panic = std::panic::AssertUnwindSafe(|| a.look_with(panics));
        std::panic::catch_unwind(panic).unwrap_err();
        assert_eq!(a.look_with(|_| unreachable!()), [""; 0]);
        assert_eq!(a.networks(), [1]);
        dir.put("list.txt", "192.0.2.3\n");
        a.assert_second_look(&["INFO list of suspects a: renewed, 1 network".to_owned()]);
    }

    #[test]
    fn another_file_is_another_version_even_with_the_same_time_and_size() {
        let dir = Dir::new("versions");
        let version = |name: &str| {
            let file = File::open(dir.path(name)).unwrap();
            Version::of(&file.metadata().unwrap())
        };
        let set_time = |name: &str, secs: u64| {
            let file = File::options().append(true).open(dir.path(name)).unwrap();
            file.set_modified(UNIX_EPOCH + Duration::from_secs(secs))
                .unwrap();
        };
        dir.put("list.txt", "192.0.2.1\n");
        set_time("list.txt", 1_800_000_000);
        let first = version("list.txt");
        assert_eq!(first, version("list.txt"));
        assert_eq!(first.unix_secs(), 1_800_000_000);

        set_time("list.txt", 1_800_000_001);
        assert_ne!(first, version("list.txt"), "another time");
        std::fs::write(dir.path("list.txt"), "192.0.2.11\n").unwrap();
        set_time("list.txt", 1_800_000_000);
        assert_ne!(first, version("list.txt"), "another size");

        #[cfg(unix)]
        {
            dir.put("list.txt", "192.0.2.1\n");
            set_time("list.txt", 1_800_000_000);
            let mut a = Looking::at(dir.path("list.txt"));
            a.look();
            std::fs::write(dir.path("next"), "192.0.2.2\n").unwrap();
            set_time("next", 1_800_000_000);
            std::fs::rename(dir.path("next"), dir.path("list.txt")).unwrap();
            a.assert_second_look(&["INFO list of suspects a: renewed, 1 network".to_owned()]);
            assert_eq!(a.networks(), [2]);
        }
        // From before 1970, which some archives use for "unknown".
        let before = Version {
            modified: UNIX_EPOCH.checked_sub(Duration::from_secs(1)),
            ..first
        };
        assert_eq!(before.unix_secs(), 0);
    }

    fn seen(n: u8) -> Seen {
        match n {
            0 => Seen::Nothing(io::ErrorKind::NotFound),
            1 => Seen::Nothing(io::ErrorKind::PermissionDenied),
            n => Seen::Version(Version {
                modified: Some(UNIX_EPOCH),
                size: n.into(),
                #[cfg(unix)]
                device_and_inode: (1, 1),
            }),
        }
    }

    #[test]
    fn due_is_what_is_new_and_has_stayed_the_same_for_one_more_look() {
        let [gone, a, b] = [0, 2, 3].map(seen);
        // The first look of all.
        for first in [gone, a] {
            assert!(is_due(first, None, None));
        }
        for (seen, last, dealt_with, due) in [
            // Nothing is new.
            (a, a, Some(a), false),
            (gone, gone, Some(gone), false),
            // New, but only since now.
            (b, a, Some(a), false),
            (gone, a, Some(a), false),
            (a, gone, Some(gone), false),
            // And now for the second time.
            (b, b, Some(a), true),
            (gone, gone, Some(a), true),
            (a, a, Some(gone), true),
            // Back to what is in use, after something else for one look.
            (a, b, Some(a), false),
            // It could not be dealt with, so it is due again and again.
            (a, a, None, true),
        ] {
            assert_eq!(
                is_due(seen, Some(last), dealt_with),
                due,
                "{seen:?} after {last:?}, {dealt_with:?} dealt with"
            );
        }
    }

    proptest! {
        /// Over any number of looks, seen as runs of the same: powgate deals with the first
        /// run at once, and with every later one that is at least two looks long, on the
        /// second; but not with one that is what it has dealt with last.
        #[test]
        fn over_time_every_run_of_two_looks_is_dealt_with_once(
            all in proptest::collection::vec(0u8..5, 1..40)
        ) {
            let (mut last, mut dealt_with) = (None, None);
            let mut dealt = Vec::new();
            for (look, &n) in all.iter().enumerate() {
                if is_due(seen(n), last, dealt_with) {
                    dealt_with = Some(seen(n));
                    dealt.push((look, n));
                }
                last = Some(seen(n));
            }
            let mut expected: Vec<(usize, u8)> = Vec::new();
            let mut start = 0;
            for run in all.chunk_by(|a, b| a == b) {
                let known = expected.last().is_some_and(|(_, n)| *n == run[0]);
                if start == 0 {
                    expected.push((0, run[0]));
                } else if run.len() >= 2 && !known {
                    expected.push((start + 1, run[0]));
                }
                start += run.len();
            }
            prop_assert_eq!(dealt, expected);
        }
    }

    /// The lists of `suspects` that `address` is on, by their position.
    fn on(suspects: &Suspects, address: &str) -> Vec<usize> {
        let before: Vec<u64> = counts(suspects, SuspectRequest::Other);
        if let Some(suspicion) = suspects.find(ip(address)) {
            assert_eq!(suspicion.requirement(), Requirement { level: 1, bits: 9 });
            suspicion.count(Decision::TooManyRequests);
        }
        let after = counts(suspects, SuspectRequest::Other);
        let counted = before
            .iter()
            .zip(after)
            .map(|(before, after)| after - before);
        let lists = counted.enumerate().filter(|(_, count)| *count > 0);
        lists
            .map(|(list, count)| {
                assert_eq!(count, 1);
                list
            })
            .collect()
    }

    fn counts(suspects: &Suspects, kind: SuspectRequest) -> Vec<u64> {
        let count = |list: &List| list.requests.iter().nth(kind.index()).unwrap().1;
        suspects.lists().map(count).collect()
    }

    #[test]
    fn a_client_is_on_every_list_that_has_its_address() {
        let dir = Dir::new("find");
        // As many lists as there can be; the networks of list `n` are in the last one, too.
        let texts = [
            "192.0.2.0/24",
            "192.0.2.7",
            "2001:db8::/32",
            "198.51.100.0/25",
            "10.0.0.0/8\n100.64.0.0/10\nfd00::/16\n127.0.0.1",
            "203.0.113.1",
            "203.0.113.2",
        ];
        let mut lists = Vec::new();
        for (n, text) in texts
            .iter()
            .chain([&texts.join("\n")[..]].iter())
            .enumerate()
        {
            dir.put(&format!("{n}"), text);
            lists.push(list(&format!("list-{n}"), dir.path(&format!("{n}"))));
        }
        assert_eq!(lists.len(), MAX_SUSPECT_LISTS);
        let suspects = suspects(lists);
        // Nobody is on a list that has not been read.
        assert!(suspects.find(ip("192.0.2.7")).is_none());
        for list in suspects.lists() {
            list.look(&mut Looks::default(), network_list::read_file);
        }
        for (address, lists) in [
            ("192.0.2.7", &[0, 1, 7][..]),
            ("192.0.2.8", &[0, 7]),
            ("::ffff:192.0.2.8", &[0, 7]),
            ("192.0.3.7", &[]),
            ("2001:db8:1::9", &[2, 7]),
            ("2001:db9::9", &[]),
            ("198.51.100.127", &[3, 7]),
            ("198.51.100.128", &[]),
            ("203.0.113.1", &[5, 7]),
            ("203.0.113.2", &[6, 7]),
            // Not public, whatever the lists say.
            ("10.1.2.3", &[]),
            ("::ffff:10.1.2.3", &[]),
            ("100.64.1.1", &[]),
            ("fd00::1", &[]),
            ("127.0.0.1", &[]),
        ] {
            assert_eq!(on(&suspects, address), lists, "{address}");
        }
    }

    #[test]
    fn requests_count_as_what_the_gate_makes_of_them() {
        let dir = Dir::new("count");
        dir.put("a", "192.0.2.1");
        let suspects = suspects(vec![list("a", dir.path("a"))]);
        let list = suspects.lists().next().unwrap();
        list.look(&mut Looks::default(), network_list::read_file);
        let suspicion = suspects.find(ip("192.0.2.1")).unwrap();
        for (decision, times) in [
            (Decision::RateLimitToken { token_id: 1 }, 1),
            (Decision::Challenge { bits: 9 }, 2),
            (Decision::TooManyRequests, 3),
            // What the gate has nothing to do with.
            (Decision::Pass, 4),
            (Decision::RateLimitIp { route: 0 }, 5),
        ] {
            (0..times).for_each(|_| suspicion.count(decision));
        }
        let counted: Vec<_> = list
            .requests
            .iter()
            .map(|(kind, count)| (kind.as_str(), count))
            .collect();
        assert_eq!(counted, [("verified", 1), ("navigation", 2), ("other", 3)]);
    }

    /// Time that is long enough for a thread to do something short, however busy the machine is.
    const LONG: Duration = Duration::from_secs(10);

    fn wait_until(what: &str, condition: impl Fn() -> bool) {
        let started = Instant::now();
        while !condition() {
            assert!(started.elapsed() < LONG, "{what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn the_thread_goes_on_after_a_panic_and_ends_with_its_handle() {
        let (done, jobs) = channel();
        let mut count = 0;
        let end = every(Duration::from_millis(1), "the job".to_owned(), move || {
            count += 1;
            let name = std::thread::current().name().map(str::to_owned);
            done.send((count, name)).unwrap();
            assert_ne!(count, 2, "on purpose");
        })
        .unwrap();
        for count in 1..=4 {
            let job = jobs.recv_timeout(LONG);
            assert_eq!(job, Ok((count, Some("powgate-list".to_owned()))));
        }
        drop(end);
        // The thread drops its closure, and with it `done`, when it ends.
        let started = Instant::now();
        while jobs.recv_timeout(LONG).is_ok() {
            assert!(started.elapsed() < LONG, "the thread goes on");
        }
        assert_eq!(jobs.recv_timeout(LONG), Err(RecvTimeoutError::Disconnected));

        // The first job does not wait for the first period.
        let runs = Arc::new(AtomicU32::new(0));
        let ran = Arc::clone(&runs);
        let job = move || _ = ran.fetch_add(1, Ordering::Relaxed);
        let _end = every(Duration::from_secs(3600), String::new(), job).unwrap();
        wait_until("the first job", || runs.load(Ordering::Relaxed) == 1);
    }

    /// A pipe that nobody writes to, as a stand-in for a file system that does not answer.
    #[cfg(unix)]
    fn pipe(path: &Path) {
        let made = std::process::Command::new("mkfifo").arg(path).status();
        assert!(made.unwrap().success());
    }

    #[cfg(unix)]
    #[test]
    fn a_file_system_that_hangs_holds_up_one_list_and_nothing_else() {
        let dir = Dir::new("hangs");
        pipe(&dir.path("hangs"));
        dir.put("answers", "192.0.2.1");
        let suspects = suspects(vec![
            list("hangs", dir.path("hangs")),
            list("answers", dir.path("answers")),
        ]);
        let period = Duration::from_millis(1);
        let mut watches = Watches::start(Some(&suspects), period).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        // The start does not wait for ever, and says why there is no list.
        let limit = Duration::from_millis(300);
        let started = Instant::now();
        let log = log_of(|| runtime.block_on(watches.first_looks(limit)));
        let waited = started.elapsed();
        assert!(waited >= limit && waited < LONG, "{waited:?}");
        let warning = format!(
            "WARN list of suspects hangs: it takes long to read {}; the list is empty until that \
             is done",
            dir.path("hangs").display()
        );
        // Unless the machine was too busy for the other one as well.
        assert!(log.contains(&warning), "{log:?}");
        wait_until("the other list", || !on(&suspects, "192.0.2.1").is_empty());
        // It is also renewed.
        dir.put("answers", "192.0.2.2\n192.0.2.3");
        wait_until("the other list is renewed", || {
            on(&suspects, "192.0.2.1").is_empty() && !on(&suspects, "192.0.2.3").is_empty()
        });
        // Nothing waits for the thread that hangs, and the other one ends.
        let answers = Arc::downgrade(&suspects.lists[1]);
        let hangs = Arc::downgrade(&suspects.lists[0]);
        drop((watches, suspects));
        wait_until("the thread ends", || answers.strong_count() == 0);
        assert_eq!(hangs.strong_count(), 1, "the pipe did not hang");
        // Once there is an answer, that one ends as well.
        drop(File::options().write(true).open(dir.path("hangs")));
        wait_until("the other thread ends", || hangs.strong_count() == 0);
    }

    #[test]
    fn without_lists_there_are_no_threads() {
        assert!(Watches::start(None, LOOK_PERIOD).unwrap().0.is_empty());
    }
}
