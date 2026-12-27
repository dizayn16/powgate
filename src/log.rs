//! The log of a running powgate, which must never be able to stop it. (This module belongs to
//! the program; the library only emits `tracing` events.)
//!
//! Writing to stderr can fail, because whoever read it is gone: when journald is stopped, for
//! example. It can also take any length of time, because whoever reads it does not keep up:
//! a container's log driver, for example, that under an attack also gets a line from the
//! front proxy for every request. A thread that waited there would serve nobody, and no
//! protection level would fall any more.
//!
//! So nobody waits for the log. Every line goes into a queue, and one thread, `powgate-log`,
//! writes them to stderr. It does nothing else, and nothing else writes to stderr. Lines for
//! which the queue has no room, or that cannot be written, are lost. Then the log says how
//! many, in the place where they are missing, as soon as it can be written again.

use std::backtrace::{Backtrace, BacktraceStatus};
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io::{self, IsTerminal as _, Write};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::{FormatTime as _, SystemTime};

/// Most bytes that wait in the queue: some thousand lines.
const MAX_QUEUED_BYTES: usize = 1024 * 1024;

/// How long the end of the process waits for the lines that are still in the queue. Usually
/// that takes no time; this is for a log that nobody reads.
const LAST_LINES_TIME: Duration = Duration::from_secs(1);

/// The log. Dropping it writes the lines that are still in the queue, and waits for that at
/// most [`LAST_LINES_TIME`].
pub(crate) struct Log(Arc<Queue>);

impl Log {
    /// Starts the thread and has it write, from now on, every `tracing` event and the message
    /// of every panic.
    pub(crate) fn start() -> io::Result<Log> {
        let queue = Arc::new(Queue::new(MAX_QUEUED_BYTES));
        let lines = Arc::clone(&queue);
        std::thread::Builder::new()
            .name("powgate-log".to_owned())
            .spawn(move || {
                write_lines(&lines, io::stderr());
                lines.end();
            })?;

        // `RUST_LOG` overrides the default filter, e.g. `RUST_LOG=powgate=debug`.
        let filter =
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("powgate=info"));
        // Fails only if a subscriber is already installed, which nothing else does.
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(Arc::clone(&queue))
            // It would report trouble with a line to stderr, past the queue, and panic if
            // that fails as well.
            .log_internal_errors(false)
            // Colours only on a terminal, not in journald or container logs.
            .with_ansi(io::stderr().is_terminal())
            .try_init();
        log_panics(&queue);
        Ok(Log(queue))
    }

    /// Writes `line` as it is, after everything that was logged before.
    pub(crate) fn line(&self, line: &str) {
        self.0.push(format!("{line}\n").into_bytes());
    }
}

impl Drop for Log {
    fn drop(&mut self) {
        self.0.finish(LAST_LINES_TIME);
    }
}

/// Has the message of a panic written with the log. The standard library would write it to
/// stderr in the thread that panics, which would then wait for whoever reads it.
fn log_panics(queue: &Arc<Queue>) {
    let queue = Arc::clone(queue);
    std::panic::set_hook(Box::new(move |panic| {
        let thread = std::thread::current();
        let mut text = format!(
            "thread '{}' {panic}\n",
            thread.name().unwrap_or("<unnamed>")
        );
        // Only if `RUST_BACKTRACE` asks for it, as usual.
        let backtrace = Backtrace::capture();
        if backtrace.status() == BacktraceStatus::Captured {
            let _ = writeln!(text, "stack backtrace:\n{backtrace}");
        }
        queue.push(text.into_bytes());
    }));
}

/// What there is to write.
enum Entry {
    /// A line, its line break included (or a few of them that belong together).
    Line(Vec<u8>),
    /// The queue had no room for so many lines here.
    Lost(u64),
}

/// The lines between those who log and the thread that writes. Nothing is written while it
/// is locked, so a line gets in, or is lost, without waiting for anybody who reads the log.
struct Queue {
    state: Mutex<QueueState>,
    /// Notified after every change of `state`.
    changed: Condvar,
    /// Most bytes of all lines together.
    max_bytes: usize,
}

#[derive(Default)]
struct QueueState {
    /// Never two `Lost` in a row, so there are at most as many of them as there are lines,
    /// and one more.
    entries: VecDeque<Entry>,
    /// The bytes of all lines in `entries`.
    bytes: usize,
    /// Whether the thread is to end as soon as nothing is left to write.
    finishing: bool,
    /// Whether it has ended.
    ended: bool,
}

impl Queue {
    fn new(max_bytes: usize) -> Queue {
        Queue {
            state: Mutex::default(),
            changed: Condvar::new(),
            max_bytes,
        }
    }

    /// The state stays consistent between statements, so a poisoned lock is recovered rather
    /// than propagated.
    fn lock(&self) -> MutexGuard<'_, QueueState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds `line`, or counts it as lost if there is no room for it.
    fn push(&self, line: Vec<u8>) {
        let mut state = self.lock();
        let bytes = state.bytes.saturating_add(line.len());
        if bytes <= self.max_bytes {
            state.bytes = bytes;
            state.entries.push_back(Entry::Line(line));
        } else if let Some(Entry::Lost(lines)) = state.entries.back_mut() {
            *lines = lines.saturating_add(1);
        } else {
            state.entries.push_back(Entry::Lost(1));
        }
        drop(state);
        self.changed.notify_all();
    }

    /// Waits for the next entry; `None` when the log is to end and there is none left.
    fn next(&self) -> Option<Entry> {
        let nothing_to_do = |state: &mut QueueState| state.entries.is_empty() && !state.finishing;
        let mut state = self
            .changed
            .wait_while(self.lock(), nothing_to_do)
            .unwrap_or_else(PoisonError::into_inner);
        let entry = state.entries.pop_front();
        if let Some(Entry::Line(line)) = &entry {
            state.bytes = state.bytes.saturating_sub(line.len());
        }
        entry
    }

    /// Has the thread end once everything is written, and waits for that at most `limit`.
    fn finish(&self, limit: Duration) {
        let mut state = self.lock();
        state.finishing = true;
        self.changed.notify_all();
        // In time or not: the process ends now.
        drop(
            self.changed
                .wait_timeout_while(state, limit, |state| !state.ended),
        );
    }

    /// The thread has nothing left to write.
    fn end(&self) {
        self.lock().ended = true;
        self.changed.notify_all();
    }
}

/// For the `tracing` subscriber, which writes each event with one call.
impl Write for &Queue {
    fn write(&mut self, line: &[u8]) -> io::Result<usize> {
        self.push(line.to_vec());
        Ok(line.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Writes the lines of `queue` to `out` until the log ends. A line that `out` refuses is lost;
/// the next one may be luckier (there is room on the disk again, or a new reader).
fn write_lines(queue: &Queue, mut out: impl Write) {
    // The lines that are missing since the log last said so.
    let mut lost: u64 = 0;
    while let Some(entry) = queue.next() {
        let (line, missing) = match entry {
            Entry::Line(line) => (line, 0),
            Entry::Lost(missing) => (Vec::new(), missing),
        };
        lost = lost.saturating_add(missing);
        let written = if lost == 0 {
            out.write_all(&line)
        } else {
            // In one piece, so that the number is not lost where the line gets through.
            out.write_all(&[lost_lines(lost).into_bytes(), line].concat())
        };
        match written {
            Ok(()) => lost = 0,
            Err(_) if missing == 0 => lost = lost.saturating_add(1),
            Err(_) => {}
        }
    }
    if lost > 0 {
        let _ = out.write_all(lost_lines(lost).as_bytes());
    }
}

/// The line that stands for `lost` others, in the form of the events.
fn lost_lines(lost: u64) -> String {
    let mut line = String::new();
    // Writing to a `String` cannot fail.
    let _ = SystemTime.format_time(&mut Writer::new(&mut line));
    let _ = writeln!(
        line,
        "  WARN powgate::log: lines of the log missing here: {lost} (stderr was blocked, or \
         writing to it failed)"
    );
    line
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::time::Instant;

    use super::*;

    /// What nobody has to wait for takes less than this, however busy the machine is.
    const SOON: Duration = Duration::from_secs(5);

    fn queue(max_bytes: usize) -> Queue {
        Queue::new(max_bytes)
    }

    fn push(queue: &Queue, line: &str) {
        queue.push(format!("{line}\n").into_bytes());
    }

    /// Everything that the thread would write from now on, if the log ended now.
    fn written(queue: &Queue) -> Vec<String> {
        let mut out = Vec::new();
        queue.finish(Duration::ZERO);
        write_lines(queue, &mut out);
        lines(&out)
    }

    /// The lines of `out`, with only the number of those that stand for lost ones.
    fn lines(out: &[u8]) -> Vec<String> {
        let text = std::str::from_utf8(out).unwrap();
        assert!(text.is_empty() || text.ends_with('\n'), "{text:?}");
        text.lines()
            .map(|line| match line.split_once("missing here: ") {
                Some((_, rest)) => format!("lost {}", rest.split(' ').next().unwrap()),
                None => line.to_owned(),
            })
            .collect()
    }

    #[test]
    fn lines_are_lost_where_there_is_no_room_and_counted_there() {
        // Room for three lines of 5 bytes.
        let queue = queue(15);
        for line in ["1111", "2222", "3333", "4444", "5555"] {
            push(&queue, line);
        }
        // One is written, so the next one fits, and then none.
        assert!(matches!(queue.next(), Some(Entry::Line(line)) if line == b"1111\n"));
        push(&queue, "6666");
        push(&queue, "7777");
        // A shorter one does not overtake the others: there is no room for it either.
        push(&queue, "8");
        assert_eq!(
            written(&queue),
            ["2222", "3333", "lost 2", "6666", "lost 2"]
        );
        // All of the room is there again, and a line that needs all of it fits.
        let (all, too_much) = ("a".repeat(14), "b".repeat(15));
        push(&queue, &all);
        assert_eq!(written(&queue), [all]);
        push(&queue, &too_much);
        assert_eq!(written(&queue), ["lost 1"]);
    }

    /// Takes the calls to `write` that `accepts` says yes to, counted from 0.
    struct Unreliable<'a> {
        out: &'a mut Vec<u8>,
        calls: usize,
        accepts: fn(usize) -> bool,
    }

    impl Write for Unreliable<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            if (self.accepts)(self.calls - 1) {
                self.out.write(bytes)
            } else {
                Err(io::ErrorKind::BrokenPipe.into())
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn lines_that_cannot_be_written_are_counted_and_the_next_one_is_tried() {
        for (accepts, expected) in [
            // It fails for a while, and then for one line.
            (
                (|call| !matches!(call, 1..=3 | 6)) as fn(usize) -> bool,
                &["0", "lost 3", "4", "5", "lost 1", "7"][..],
            ),
            // Until the log ends: then the number is all there is to say.
            (|call| call == 0 || call == 8, &["0", "lost 7"]),
            // For good.
            (|_| false, &[]),
        ] {
            let queue = queue(1000);
            (0..8).for_each(|line| push(&queue, &line.to_string()));
            queue.finish(Duration::ZERO);
            let mut out = Vec::new();
            write_lines(
                &queue,
                Unreliable {
                    out: &mut out,
                    calls: 0,
                    accepts,
                },
            );
            assert_eq!(lines(&out), expected);
        }

        // Lines that found no room and lines that could not be written add up.
        let queue = queue(4);
        (0..5).for_each(|line| push(&queue, &line.to_string()));
        assert!(matches!(queue.next(), Some(Entry::Line(line)) if line == b"0\n"));
        push(&queue, "5");
        queue.finish(Duration::ZERO);
        let mut out = Vec::new();
        let unreliable = Unreliable {
            out: &mut out,
            calls: 0,
            accepts: |call| call > 1,
        };
        write_lines(&queue, unreliable);
        assert_eq!(lines(&out), ["lost 4", "5"]);
    }

    /// Hands every line to the test, and then waits until the test lets it go on.
    struct Stalling(Sender<Vec<u8>>, Receiver<()>);

    impl Write for Stalling {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.send(bytes.to_vec()).unwrap();
            let _ = self.1.recv();
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn nobody_waits_for_a_log_that_is_not_read() {
        let queue = Arc::new(queue(10));
        let (written, out) = channel();
        let (go_on, wait) = channel();
        let lines = Arc::clone(&queue);
        std::thread::spawn(move || {
            write_lines(&lines, Stalling(written, wait));
            lines.end();
        });
        push(&queue, "first");
        assert_eq!(out.recv_timeout(SOON).unwrap(), b"first\n");
        // The thread is stuck from here on. As `tracing` does it:
        let started = Instant::now();
        let mut events = &*queue;
        for _ in 0..1000 {
            events.write_all(b"event\n").unwrap();
        }
        assert!(started.elapsed() < SOON, "{:?}", started.elapsed());
        // The end of the process waits for as long as it was told, and no longer.
        let limit = Duration::from_millis(200);
        let started = Instant::now();
        queue.finish(limit);
        let waited = started.elapsed();
        assert!(waited >= limit && waited < limit + SOON, "{waited:?}");

        // Once the log is read again, the end comes with the last line.
        let started = Instant::now();
        drop(go_on);
        queue.finish(Duration::from_secs(60));
        assert!(started.elapsed() < SOON, "{:?}", started.elapsed());
        assert_eq!(out.recv_timeout(SOON).unwrap(), b"event\n");
        let lost = String::from_utf8(out.recv_timeout(SOON).unwrap()).unwrap();
        assert!(
            lost.contains("  WARN powgate::log: lines of the log missing here: 999 ("),
            "{lost}"
        );
        assert!(out.recv_timeout(SOON).is_err(), "that was all");
    }

    #[test]
    fn the_message_of_a_panic_goes_into_the_log() {
        let queue = Arc::new(queue(1_000_000));
        // The hook is that of the whole process, and so of the other tests, too.
        let before = std::panic::take_hook();
        log_panics(&queue);
        let thread = std::thread::Builder::new()
            .name("unlucky".to_owned())
            .spawn(|| panic!("on {}", "purpose"))
            .unwrap();
        assert!(thread.join().is_err());
        std::panic::set_hook(before);
        let written = written(&queue);
        assert!(
            written
                .iter()
                .any(|line| line.starts_with("thread 'unlucky' panicked at src/log.rs:")),
            "{written:?}"
        );
        assert!(written.iter().any(|line| line == "on purpose"));
    }
}
