#![allow(
    clippy::unwrap_used,
    reason = "a failing assertion is how a test reports; panicking here is the point"
)]
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use super::{Git as _, GitError, with_deadline};

#[test]
fn the_watchdog_leaves_with_the_operation() {
    // The watchdog is joined before this returns, so a quick operation must mean a quick
    // return: a watchdog that slept out the whole deadline would hold this for minutes, and
    // one that was never joined would leave a thread behind per clone.
    let started = Instant::now();
    let value = with_deadline(|interrupt| {
        assert!(!interrupt.load(Ordering::Relaxed));
        Ok::<_, GitError>(7)
    })
    .unwrap();
    assert_eq!(value, 7);
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// A repository with one commit, and a local identity so committing needs no global config.
fn origin(dir: &std::path::Path) -> gix::Repository {
    gix::init(dir).unwrap();
    std::fs::write(
        dir.join(".git/config"),
        "[user]\n\tname = Test\n\temail = test@localhost\n",
    )
    .unwrap();
    let repo = gix::open(dir).unwrap();
    let tree = repo.empty_tree().id();
    repo.commit("HEAD", "first", tree, gix::commit::NO_PARENT_IDS)
        .unwrap();
    repo
}

/// Add an empty commit on top of whatever `HEAD` is.
fn commit_on_top(repo: &gix::Repository, message: &str) -> gix::ObjectId {
    let parent = repo.head_id().unwrap().detach();
    let tree = repo.empty_tree().id();
    repo.commit("HEAD", message, tree, [parent])
        .unwrap()
        .detach()
}

#[test]
fn a_clone_whose_remote_moved_on_reports_itself_behind() {
    // `check_updates` reported nothing for every plugin for as long as it existed, because
    // `latest` came from `refs/remotes/origin/HEAD` — a ref the clone writes once and a fetch
    // never touches. Nothing caught it: the service's own test feeds it a canned status, and the
    // live test clones and fetches without moving the remote in between, so it asserted exactly
    // the case where a stale `latest` is still correct.
    //
    // No network: the remote is a second repository on disk, which `gix` fetches over its file
    // transport the same way it would over https.
    let dir = std::env::temp_dir().join(format!("vrcnext-git-behind-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let remote_dir = dir.join("remote");
    let clone_dir = dir.join("clone");
    std::fs::create_dir_all(&remote_dir).unwrap();

    let remote = origin(&remote_dir);
    let cloned_at = super::GixGit
        .clone_repo(remote_dir.to_str().unwrap(), &clone_dir)
        .unwrap();

    // Level with the remote: nothing to report, which is all the old code ever managed to say.
    let level = super::GixGit.fetch_status(&clone_dir).unwrap();
    assert_eq!(level.current, cloned_at);
    assert_eq!(level.latest, cloned_at);
    assert!(!level.is_behind(), "a fresh clone is not behind: {level:?}");

    let moved_on = commit_on_top(&remote, "second").to_string();
    let behind = super::GixGit.fetch_status(&clone_dir).unwrap();
    assert_eq!(behind.current, cloned_at, "the clone itself did not move");
    assert_eq!(behind.latest, moved_on, "and the remote's new head is seen");
    assert!(behind.is_behind(), "which is an update: {behind:?}");
    assert_eq!(
        behind
            .changelog
            .iter()
            .map(|e| e.summary.as_str())
            .collect::<Vec<_>>(),
        ["second"],
        "the one commit it is behind by"
    );

    std::fs::remove_dir_all(dir).ok();
}

/// Set in the child process [`a_machine_wide_autocrlf_does_not_change_what_is_checked_out`]
/// spawns, naming its scratch directory.
const CHILD_DIR: &str = "VRCNEXT_TEST_GIT_CONFIG_CHILD";

/// A one-commit repository holding `files` at its root, with LF line endings, signed as the
/// plugin `demo` the way `sign-plugin.mjs` signs: over the committed bytes.
fn signed_origin(dir: &std::path::Path, files: &[(&str, &str)]) {
    use ed25519_dalek::Signer as _;
    use gix::objs::tree::{Entry, EntryKind};

    let repo = origin(dir);
    for (name, content) in files {
        std::fs::write(dir.join(name), content).unwrap();
    }
    let digest = crate::signing::tree_digest(dir).unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let signature = key.sign(&crate::signing::message("demo", &digest));
    let sig = serde_json::json!({
        "version": 1,
        "algorithm": "ed25519",
        "id": "demo",
        "publicKey": crate::signing::hex(&key.verifying_key().to_bytes()),
        "digest": digest,
        "signature": crate::signing::hex(&signature.to_bytes()),
        "signedAt": 1_759_000_000,
    })
    .to_string();
    std::fs::write(dir.join(crate::signing::SIGNATURE_FILE), &sig).unwrap();

    let mut all: Vec<(String, String)> = files
        .iter()
        .map(|(n, c)| ((*n).to_owned(), (*c).to_owned()))
        .collect();
    all.push((crate::signing::SIGNATURE_FILE.to_owned(), sig));
    all.sort();
    let entries = all
        .iter()
        .map(|(name, content)| Entry {
            mode: EntryKind::Blob.into(),
            filename: name.as_str().into(),
            oid: repo.write_blob(content).unwrap().detach(),
        })
        .collect();
    let tree = repo
        .write_object(gix::objs::Tree { entries })
        .unwrap()
        .detach();
    let parent = repo.head_id().unwrap().detach();
    repo.commit("HEAD", "signed", tree, [parent]).unwrap();
}

const LF_SOURCE: &str = "export default {\n  id: 'demo',\n};\n";

#[test]
fn a_machine_wide_autocrlf_does_not_change_what_is_checked_out() {
    // On Windows, Git for Windows (scoop's too) sets `core.autocrlf=true` in its system config.
    // The clone read it, wrote CRLF, and every install failed as unsigned. Configuration comes
    // from the environment, which a test cannot change for its own process without `unsafe`, so
    // this re-runs the test binary with `GIT_CONFIG_SYSTEM`, `GIT_CONFIG_GLOBAL`, `HOME` and
    // `XDG_CONFIG_HOME` all pointing at a config that sets it.
    let dir = std::env::temp_dir().join(format!("vrcnext-git-autocrlf-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("gitconfig");
    std::fs::write(&config, "[core]\n\tautocrlf = true\n\teol = crlf\n").unwrap();

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "git::tests::autocrlf_child",
            "--ignored",
            "--nocapture",
        ])
        .env(CHILD_DIR, &dir)
        .env("GIT_CONFIG_SYSTEM", &config)
        .env("GIT_CONFIG_GLOBAL", &config)
        .env("HOME", &dir)
        .env("USERPROFILE", &dir)
        .env("XDG_CONFIG_HOME", &dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "child failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::remove_dir_all(dir).ok();
}

#[test]
#[ignore = "run by a_machine_wide_autocrlf_does_not_change_what_is_checked_out, with its environment"]
fn autocrlf_child() {
    let Some(dir) = std::env::var_os(CHILD_DIR).map(std::path::PathBuf::from) else {
        return;
    };
    let remote = dir.join("remote");
    std::fs::create_dir_all(&remote).unwrap();
    signed_origin(&remote, &[("main.ts", LF_SOURCE)]);

    // The environment really does carry the setting: a clone trusting the machine converts.
    let trusting = dir.join("trusting");
    let mut prepare = gix::prepare_clone(remote.to_str().unwrap(), &trusting).unwrap();
    let (mut checkout, _) = prepare
        .fetch_then_checkout(
            gix::progress::Discard,
            &std::sync::atomic::AtomicBool::new(false),
        )
        .unwrap();
    checkout
        .main_worktree(
            gix::progress::Discard,
            &std::sync::atomic::AtomicBool::new(false),
        )
        .unwrap();
    let converted = std::fs::read_to_string(trusting.join("main.ts")).unwrap();
    assert!(
        converted.contains("\r\n"),
        "the injected config was not read: {converted:?}"
    );

    let clone = dir.join("clone");
    super::GixGit
        .clone_repo(remote.to_str().unwrap(), &clone)
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(clone.join("main.ts")).unwrap(),
        LF_SOURCE
    );
    crate::signing::verify(&clone, "demo").unwrap();
}

#[test]
fn gitattributes_line_endings_do_not_change_what_is_checked_out() {
    // A plugin's own `.gitattributes` applies whatever the machine's config says. The signer
    // digests committed blobs, so the checkout has to hold them unconverted.
    let dir = std::env::temp_dir().join(format!("vrcnext-git-attrs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let remote = dir.join("remote");
    std::fs::create_dir_all(&remote).unwrap();
    signed_origin(
        &remote,
        &[
            (".gitattributes", "* text eol=crlf\n*.ts ident\n"),
            ("main.ts", "// $Id$\nexport default 1;\n"),
        ],
    );

    let clone = dir.join("clone");
    super::GixGit
        .clone_repo(remote.to_str().unwrap(), &clone)
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(clone.join("main.ts")).unwrap(),
        "// $Id$\nexport default 1;\n"
    );
    crate::signing::verify(&clone, "demo").unwrap();
    std::fs::remove_dir_all(dir).ok();
}
