//! Git, in-process: the [`Git`] trait and its `gix` implementation.
//!
//! The bridge never shells out to `git`. It does not exist on most Windows machines, its output
//! is a moving target, and every argument would be one more thing a repository could influence.
//! `gix` with a rustls transport does the two things that are needed — a shallow clone and a
//! fetch — in pure Rust.
//!
//! The trait exists so the install pipeline can be tested with a fake that writes files instead
//! of touching the network. [`GixGit`] is the only real implementation.
//!
//! Every operation runs under a 120 s deadline enforced through `gix`'s interrupt flag, which it
//! checks between pack chunks: a stalled remote costs at most that long, and never a thread.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;

use gix::progress::Discard;

/// Longest a clone or fetch may run.
pub const NETWORK_DEADLINE: Duration = Duration::from_secs(120);

/// How much history a clone carries. One commit: the code, and nothing to walk.
const CLONE_DEPTH: u32 = 1;

/// How much history a fetch brings in for the changelog. Fifty is what `check_updates` reports
/// at most; fetching more would be paying for entries nobody sees.
pub const CHANGELOG_LIMIT: u32 = 50;

/// Why a git operation failed. The message is safe to show: it names the failure, not the
/// repository's content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GitError {
    /// Clone failed; the destination has been removed.
    #[error("clone failed: {0}")]
    Clone(String),
    /// Fetch failed; the clone is unchanged.
    #[error("fetch failed: {0}")]
    Fetch(String),
    /// The deadline passed.
    #[error("timed out after {}s", NETWORK_DEADLINE.as_secs())]
    Timeout,
    /// The clone directory is not a repository this bridge made.
    #[error("not a plugin clone: {0}")]
    NotARepository(String),
}

/// One commit on the remote that the local clone does not have.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangelogEntry {
    /// Full hex id.
    pub commit: String,
    /// First line of the message.
    pub summary: String,
    /// Commit time, seconds since the epoch.
    pub time: i64,
}

/// What a fetch found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteStatus {
    /// The local HEAD.
    pub current: String,
    /// The remote default branch's head.
    pub latest: String,
    /// Commits on the remote not reachable locally, at most [`CHANGELOG_LIMIT`]. If the walk hit
    /// the limit without reaching `current`, the clone is *at least* this far behind.
    pub changelog: Vec<ChangelogEntry>,
}

impl RemoteStatus {
    /// Whether an update is available.
    #[must_use]
    pub fn is_behind(&self) -> bool {
        self.current != self.latest
    }
}

/// The two git operations the bridge needs.
pub trait Git: Send + Sync {
    /// Clone `url`'s default branch, depth 1, into `dest` (which must not exist). Returns the
    /// head commit's hex id. On failure `dest` is removed.
    ///
    /// # Errors
    ///
    /// [`GitError::Clone`] or [`GitError::Timeout`].
    fn clone_repo(&self, url: &str, dest: &Path) -> Result<String, GitError>;

    /// Fetch `origin` for the clone at `repo` and compare it with the local head.
    ///
    /// # Errors
    ///
    /// [`GitError::Fetch`], [`GitError::Timeout`] or [`GitError::NotARepository`].
    fn fetch_status(&self, repo: &Path) -> Result<RemoteStatus, GitError>;
}

/// The `gix` implementation.
pub struct GixGit;

impl Git for GixGit {
    fn clone_repo(&self, url: &str, dest: &Path) -> Result<String, GitError> {
        let result = with_deadline(|interrupt| clone_inner(url, dest, interrupt));
        if result.is_err() {
            // Whatever half-arrived must not be mistaken for a plugin later.
            let _ = std::fs::remove_dir_all(dest);
        }
        result
    }

    fn fetch_status(&self, repo: &Path) -> Result<RemoteStatus, GitError> {
        with_deadline(|interrupt| fetch_inner(repo, interrupt))
    }
}

/// Run `op` with an interrupt flag that a watchdog thread raises at the deadline.
///
/// The watchdog is a thread rather than a timer because `gix` is synchronous: nothing else is
/// awake to flip the flag. It exits on its own once the deadline passes; a finished operation
/// does not need to stop it.
fn with_deadline<T>(op: impl FnOnce(&AtomicBool) -> Result<T, GitError>) -> Result<T, GitError> {
    let interrupt = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&interrupt);
    // The watchdog waits on a channel rather than sleeping, so it leaves as soon as the operation
    // does: dropping `done` wakes it with a disconnect, and only a real timeout sets the flag.
    let (done, finished) = std::sync::mpsc::channel::<()>();
    let watchdog = std::thread::spawn(move || {
        if finished.recv_timeout(NETWORK_DEADLINE) == Err(RecvTimeoutError::Timeout) {
            flag.store(true, Ordering::Relaxed);
        }
    });
    let result = op(&interrupt);
    drop(done);
    let _ = watchdog.join();
    if interrupt.load(Ordering::Relaxed) && result.is_err() {
        return Err(GitError::Timeout);
    }
    result
}

fn depth(n: u32) -> gix::remote::fetch::Shallow {
    std::num::NonZeroU32::new(n).map_or(gix::remote::fetch::Shallow::NoChange, |depth| {
        gix::remote::fetch::Shallow::DepthAtRemote(depth)
    })
}

fn clone_inner(url: &str, dest: &Path, interrupt: &AtomicBool) -> Result<String, GitError> {
    let failed = |error: gix::Error| GitError::Clone(sanitise(&error.to_string()));
    let mut prepare = gix::clone::PrepareFetch::new(
        url,
        dest,
        gix::create::Kind::WithWorktree,
        gix::create::Options::default(),
        isolated_open_options(),
    )
    .map_err(failed)?
    .with_shallow(depth(CLONE_DEPTH));
    let (mut checkout, _) = prepare
        .fetch_then_checkout(Discard, interrupt)
        .map_err(failed)?;
    let (repo, _) = checkout.main_worktree(Discard, interrupt).map_err(failed)?;
    restore_committed_bytes(&repo).map_err(failed)?;
    let head = repo.head_id().map_err(failed)?;
    Ok(head.to_string())
}

/// How a clone is opened: from its own `.git/config` only.
///
/// `gix::prepare_clone` trusts the machine fully, so it reads the git installation's, the
/// system's and the user's configuration, as `git` does. A Windows Git sets `core.autocrlf=true`
/// in its system config, which turned every LF into CRLF on checkout, so the tree digest no longer
/// matched the one `sign-plugin.mjs` takes from git's objects and every install failed as
/// unsigned. The same configuration can also name filter drivers — programs, such as `git-lfs` —
/// that a checkout would run, and the bridge never runs a program a repository chose.
///
/// The environment stays closed too (`GIT_CONFIG_*`, `HOME`, `XDG_CONFIG_HOME`), except the
/// HTTP transport's variables, so a proxy the user set still carries the clone. Update checks open
/// an installed plugin's repository the same way.
fn isolated_open_options() -> gix::open::Options {
    let mut permissions = gix::open::Permissions::isolated();
    permissions.env.http_transport = gix::sec::Permission::Allow;
    gix::open::Options::isolated().permissions(permissions)
}

/// Rewrite every checked-out file whose bytes differ from its committed blob.
///
/// Isolated configuration removes `core.autocrlf`, but the repository's own `.gitattributes`
/// still applies on checkout: `text eol=crlf`, `ident` or `working-tree-encoding` would change
/// the bytes written, and `gix` offers no switch to ignore in-tree attributes. The signer digests
/// the committed blobs, and the build must compile exactly what was signed, so the working tree
/// is made to hold them byte for byte. Only regular files the checkout itself wrote are touched;
/// a symlink is left for the signature check to refuse.
fn restore_committed_bytes(repo: &gix::Repository) -> gix::Result<()> {
    let Some(workdir) = repo.workdir() else {
        return Ok(());
    };
    let index = repo.open_index()?;
    for entry in index.entries() {
        if !matches!(
            entry.mode,
            gix::index::entry::Mode::FILE | gix::index::entry::Mode::FILE_EXECUTABLE
        ) {
            continue;
        }
        let relative = gix::path::try_from_bstr(entry.path(&index))?;
        let path = workdir.join(relative);
        let is_file = std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_file());
        if !is_file {
            continue;
        }
        let blob = repo.find_object(entry.id)?;
        let on_disk = std::fs::read(&path).map_err(gix::Error::from_error)?;
        if on_disk != blob.data {
            std::fs::write(&path, &blob.data).map_err(gix::Error::from_error)?;
        }
    }
    Ok(())
}

/// The identity the reflog records for a fetch's ref updates. Isolated configuration has no
/// `user.*`, and `gix` refuses to update a ref without a committer; a clone supplies its own.
const FETCH_IDENTITY: [&str; 2] = [
    "committer.name=vrcnext-bridge",
    "committer.email=vrcnext-bridge@localhost",
];

fn fetch_inner(path: &Path, interrupt: &AtomicBool) -> Result<RemoteStatus, GitError> {
    let repo = gix::open_opts(
        path,
        isolated_open_options().config_overrides(FETCH_IDENTITY),
    )
    .map_err(|error| GitError::NotARepository(sanitise(&error.to_string())))?;
    let failed = |error: gix::Error| GitError::Fetch(sanitise(&error.to_string()));

    let current = repo.head_id().map_err(failed)?.detach();
    let outcome = repo
        .find_remote("origin")
        .map_err(failed)?
        .connect(gix::remote::Direction::Fetch)
        .map_err(failed)?
        .prepare_fetch(Discard, gix::remote::ref_map::Options::default())
        .map_err(failed)?
        .with_shallow(depth(CHANGELOG_LIMIT))
        .receive(Discard, interrupt)
        .map_err(failed)?;

    let latest = remote_tip(&outcome).ok_or_else(|| {
        GitError::Fetch("the remote advertised no branch to compare against".to_owned())
    })?;

    let changelog = if latest == current {
        Vec::new()
    } else {
        changelog(&repo, latest, current).map_err(failed)?
    };
    Ok(RemoteStatus {
        current: current.to_string(),
        latest: latest.to_string(),
        changelog,
    })
}

/// What the remote just advertised for the branch this clone tracks.
///
/// Taken from the fetch's own ref map rather than from a ref in the clone, which is what this got
/// wrong for as long as `check_updates` existed. It read `refs/remotes/origin/HEAD`, and nothing
/// writes that ref after the clone: the only refspec is `+refs/heads/<branch>:refs/remotes/origin/<branch>`,
/// so `origin/HEAD` stayed pinned at the commit the clone saw — which is also the local `HEAD`.
/// `current == latest` always held, [`RemoteStatus::is_behind`] was always false, and no plugin
/// was ever reported as having an update. Only `update` worked, because it never consults this.
///
/// One mapping, because the clone configures one refspec; `find_map` takes the first that resolved
/// to an id. An unborn branch advertises none, which is the `None` the caller turns into an error.
fn remote_tip(outcome: &gix::remote::fetch::Outcome) -> Option<gix::ObjectId> {
    outcome
        .ref_map
        .mappings
        .iter()
        .find_map(|mapping| mapping.remote.as_id().map(ToOwned::to_owned))
}

/// Commits from `latest` back to (excluding) `current`, newest first, capped.
///
/// The clone is shallow, so the walk simply ends when history runs out; `with_hidden` handles
/// the case where `current` is still reachable.
fn changelog(
    repo: &gix::Repository,
    latest: gix::ObjectId,
    current: gix::ObjectId,
) -> gix::Result<Vec<ChangelogEntry>> {
    let mut entries = Vec::new();
    let walk = repo.rev_walk([latest]).with_hidden([current]).all()?;
    for info in walk.take(CHANGELOG_LIMIT as usize) {
        let info = info?;
        let commit = info.object()?;
        let summary = commit
            .message()
            .map(|message| message.summary().to_string())
            .unwrap_or_default();
        let time = commit.time().map(|time| time.seconds).unwrap_or_default();
        entries.push(ChangelogEntry {
            commit: info.id.to_string(),
            summary: truncate(&summary, 200),
            time,
        });
    }
    Ok(entries)
}

fn truncate(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

/// Flatten a `gix` error for the wire: one line, bounded, backticks stripped.
fn sanitise(message: &str) -> String {
    let flat: String = message
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace('`', "'");
    truncate(&flat, 300)
}

#[cfg(test)]
mod tests;
