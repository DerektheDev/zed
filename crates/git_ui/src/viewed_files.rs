//! Tracks which files a reviewer has marked as viewed in the Git diff views.
//!
//! A mark belongs to the exact content that was reviewed, not to a path, so
//! editing a file after marking it viewed clears the mark. Proving that by
//! hashing every changed file on every Git status refresh would be far too
//! expensive, so this mirrors the stat cache Git keeps in its own index: the
//! cheap `(mtime, size)` pair gates access to the expensive content hash, and
//! the hash is recomputed only when that pair changes.
//!
//! Marks are deliberately independent of staging. Staging a file does not
//! change the content being reviewed, so it leaves the mark alone.

use collections::HashMap;
use fs::MTime;
use git::repository::RepoPath;
use gpui::SharedString;
use project::git_store::RepositoryId;
use sha2::{Digest as _, Sha256};

/// Filesystem stat data cheap enough to compare on every refresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileStat {
    pub mtime: Option<MTime>,
    pub size: u64,
}

impl FileStat {
    /// Whether this stat proves the file still holds the content that
    /// `previous` was recorded against.
    ///
    /// An absent mtime proves nothing, so it always forces the content check.
    /// Re-hashing needlessly costs a little work; the opposite mistake would
    /// leave a file marked viewed against a diff nobody looked at.
    fn proves_unchanged(&self, previous: &Self) -> bool {
        self.mtime.is_some() && self.mtime == previous.mtime && self.size == previous.size
    }
}

/// Identifies the content a reviewer actually saw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentId {
    /// A hash of the file's text as the diff displayed it.
    Hash([u8; 32]),
    /// The file has no working copy, as with a deletion, leaving no text to
    /// hash. Such a diff is fixed by the committed blob alone, and moving HEAD
    /// clears every mark in the repository regardless.
    NoWorkingCopy,
}

impl ContentId {
    /// Hashes text supplied in chunks, so a `Rope` can be hashed without first
    /// being flattened into a single allocation.
    pub fn hash<'a>(chunks: impl IntoIterator<Item = &'a str>) -> Self {
        let mut hasher = Sha256::new();
        for chunk in chunks {
            hasher.update(chunk.as_bytes());
        }
        Self::Hash(hasher.finalize().into())
    }
}

/// What a reviewer saw when they marked a file viewed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    pub stat: Option<FileStat>,
    pub content: ContentId,
}

/// The state of a file's mark once reconciled against the file as it is now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    /// The file carries no mark.
    NotViewed,
    /// The stat gate proves the content is untouched since it was marked.
    Viewed,
    /// The stat moved, so the content must be hashed to decide. The file stays
    /// marked until that check resolves, which keeps a file from flickering out
    /// of the viewed state on a mere `touch`.
    NeedsContentCheck,
    /// The file gained or lost its working copy, so the mark has been dropped.
    Stale,
}

/// How a pending content check turned out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentCheck {
    /// The content is byte-for-byte what was reviewed; the mark survives and
    /// the stat gate is re-armed so the file is not hashed again for free.
    Confirmed,
    /// The content differs from what was reviewed; the mark has been dropped.
    Invalidated,
}

#[derive(Debug, Default)]
struct RepositoryMarks {
    /// The commit the marked diffs were taken against. Every diff in these
    /// views is computed against HEAD, so when HEAD moves, each mark describes
    /// a diff that no longer exists.
    head: Option<SharedString>,
    files: HashMap<RepoPath, Fingerprint>,
}

/// Viewed marks for every repository in a workspace.
///
/// Marks are keyed by repository as well as path, so two repositories in a
/// multi-root workspace that share a relative path do not share marks.
#[derive(Debug, Default)]
pub struct ViewedFiles {
    repositories: HashMap<RepositoryId, RepositoryMarks>,
}

impl ViewedFiles {
    pub fn is_viewed(&self, repository: RepositoryId, path: &RepoPath) -> bool {
        self.repositories
            .get(&repository)
            .is_some_and(|marks| marks.files.contains_key(path))
    }

    pub fn mark_viewed(
        &mut self,
        repository: RepositoryId,
        path: RepoPath,
        fingerprint: Fingerprint,
    ) {
        self.repositories
            .entry(repository)
            .or_default()
            .files
            .insert(path, fingerprint);
    }

    /// Drops a file's mark, reporting whether one was there to drop.
    pub fn mark_unviewed(&mut self, repository: RepositoryId, path: &RepoPath) -> bool {
        self.repositories
            .get_mut(&repository)
            .is_some_and(|marks| marks.files.remove(path).is_some())
    }

    /// Records the commit a repository's marks are taken against, dropping them
    /// all if it has moved. Reports whether any mark was dropped.
    pub fn set_head(&mut self, repository: RepositoryId, head: Option<SharedString>) -> bool {
        let marks = self.repositories.entry(repository).or_default();
        if marks.head == head {
            return false;
        }
        marks.head = head;
        let had_marks = !marks.files.is_empty();
        marks.files.clear();
        had_marks
    }

    /// Reconciles a file's mark against the file as it is now, dropping the
    /// mark outright if the file gained or lost its working copy.
    ///
    /// `stat` is `None` when the file has no working copy, as for a deletion.
    pub fn check(
        &mut self,
        repository: RepositoryId,
        path: &RepoPath,
        stat: Option<FileStat>,
    ) -> Check {
        let Some(marks) = self.repositories.get_mut(&repository) else {
            return Check::NotViewed;
        };
        let Some(fingerprint) = marks.files.get(path) else {
            return Check::NotViewed;
        };

        match (fingerprint.content, fingerprint.stat, stat) {
            (ContentId::NoWorkingCopy, _, None) => Check::Viewed,
            (ContentId::Hash(_), Some(previous), Some(current)) => {
                if current.proves_unchanged(&previous) {
                    Check::Viewed
                } else {
                    Check::NeedsContentCheck
                }
            }
            _ => {
                marks.files.remove(path);
                Check::Stale
            }
        }
    }

    /// Resolves the content check that [`Check::NeedsContentCheck`] asked for.
    pub fn resolve_content_check(
        &mut self,
        repository: RepositoryId,
        path: &RepoPath,
        stat: FileStat,
        content: ContentId,
    ) -> ContentCheck {
        let Some(marks) = self.repositories.get_mut(&repository) else {
            return ContentCheck::Invalidated;
        };
        let Some(fingerprint) = marks.files.get_mut(path) else {
            return ContentCheck::Invalidated;
        };

        if fingerprint.content == content {
            fingerprint.stat = Some(stat);
            ContentCheck::Confirmed
        } else {
            marks.files.remove(path);
            ContentCheck::Invalidated
        }
    }

    /// Drops marks for files that have left the changeset, so that a file which
    /// later reappears is reviewed afresh.
    pub fn retain(&mut self, repository: RepositoryId, keep: impl Fn(&RepoPath) -> bool) {
        if let Some(marks) = self.repositories.get_mut(&repository) {
            marks.files.retain(|path, _| keep(path));
        }
    }

    pub fn viewed_count(&self, repository: RepositoryId) -> usize {
        self.repositories
            .get(&repository)
            .map_or(0, |marks| marks.files.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo_path(path: &str) -> RepoPath {
        RepoPath::new(path).unwrap()
    }

    fn stat(seconds: u64, size: u64) -> FileStat {
        FileStat {
            mtime: Some(MTime::from_seconds_and_nanos(seconds, 0)),
            size,
        }
    }

    fn fingerprint(stat: FileStat, text: &str) -> Fingerprint {
        Fingerprint {
            stat: Some(stat),
            content: ContentId::hash([text]),
        }
    }

    const REPO: RepositoryId = RepositoryId(1);
    const OTHER_REPO: RepositoryId = RepositoryId(2);

    #[test]
    fn marking_and_unmarking() {
        let mut viewed = ViewedFiles::default();
        let path = repo_path("src/main.rs");

        assert!(!viewed.is_viewed(REPO, &path));

        viewed.mark_viewed(
            REPO,
            path.clone(),
            fingerprint(stat(100, 12), "hello world"),
        );
        assert!(viewed.is_viewed(REPO, &path));
        assert_eq!(viewed.viewed_count(REPO), 1);

        assert!(viewed.mark_unviewed(REPO, &path));
        assert!(!viewed.is_viewed(REPO, &path));
        assert!(!viewed.mark_unviewed(REPO, &path));
    }

    #[test]
    fn unchanged_stat_skips_the_content_check() {
        let mut viewed = ViewedFiles::default();
        let path = repo_path("src/main.rs");
        viewed.mark_viewed(
            REPO,
            path.clone(),
            fingerprint(stat(100, 12), "hello world"),
        );

        assert_eq!(
            viewed.check(REPO, &path, Some(stat(100, 12))),
            Check::Viewed
        );
    }

    #[test]
    fn changed_stat_demands_the_content_check() {
        let mut viewed = ViewedFiles::default();
        let path = repo_path("src/main.rs");
        viewed.mark_viewed(
            REPO,
            path.clone(),
            fingerprint(stat(100, 12), "hello world"),
        );

        assert_eq!(
            viewed.check(REPO, &path, Some(stat(200, 12))),
            Check::NeedsContentCheck,
        );
        // The mark survives until the content check actually resolves.
        assert!(viewed.is_viewed(REPO, &path));
    }

    #[test]
    fn a_same_length_edit_invalidates_the_mark() {
        // The case a line-count heuristic would miss: one word swapped for
        // another of the same length leaves both size and line counts alone.
        let mut viewed = ViewedFiles::default();
        let path = repo_path("src/main.rs");
        viewed.mark_viewed(
            REPO,
            path.clone(),
            fingerprint(stat(100, 11), "hello world"),
        );

        assert_eq!(
            viewed.check(REPO, &path, Some(stat(200, 11))),
            Check::NeedsContentCheck,
        );
        assert_eq!(
            viewed.resolve_content_check(
                REPO,
                &path,
                stat(200, 11),
                ContentId::hash(["hello WORLD"]),
            ),
            ContentCheck::Invalidated,
        );
        assert!(!viewed.is_viewed(REPO, &path));
    }

    #[test]
    fn a_touch_that_leaves_content_alone_keeps_the_mark() {
        let mut viewed = ViewedFiles::default();
        let path = repo_path("src/main.rs");
        viewed.mark_viewed(
            REPO,
            path.clone(),
            fingerprint(stat(100, 11), "hello world"),
        );

        assert_eq!(
            viewed.check(REPO, &path, Some(stat(200, 11))),
            Check::NeedsContentCheck,
        );
        assert_eq!(
            viewed.resolve_content_check(
                REPO,
                &path,
                stat(200, 11),
                ContentId::hash(["hello world"]),
            ),
            ContentCheck::Confirmed,
        );
        assert!(viewed.is_viewed(REPO, &path));

        // The refreshed stat re-arms the gate, so the file is not hashed again.
        assert_eq!(
            viewed.check(REPO, &path, Some(stat(200, 11))),
            Check::Viewed
        );
    }

    #[test]
    fn chunked_text_hashes_the_same_as_whole_text() {
        assert_eq!(
            ContentId::hash(["hello world"]),
            ContentId::hash(["hel", "lo wo", "rld"]),
        );
    }

    #[test]
    fn an_unknown_mtime_always_forces_the_content_check() {
        let mut viewed = ViewedFiles::default();
        let path = repo_path("src/main.rs");
        let unknown = FileStat {
            mtime: None,
            size: 11,
        };
        viewed.mark_viewed(
            REPO,
            path.clone(),
            Fingerprint {
                stat: Some(unknown),
                content: ContentId::hash(["hello world"]),
            },
        );

        assert_eq!(
            viewed.check(REPO, &path, Some(unknown)),
            Check::NeedsContentCheck,
        );
    }

    #[test]
    fn a_deleted_file_stays_marked() {
        let mut viewed = ViewedFiles::default();
        let path = repo_path("src/gone.rs");
        viewed.mark_viewed(
            REPO,
            path.clone(),
            Fingerprint {
                stat: None,
                content: ContentId::NoWorkingCopy,
            },
        );

        assert_eq!(viewed.check(REPO, &path, None), Check::Viewed);
    }

    #[test]
    fn gaining_or_losing_a_working_copy_drops_the_mark() {
        let mut viewed = ViewedFiles::default();
        let deleted = repo_path("src/gone.rs");
        let present = repo_path("src/here.rs");

        viewed.mark_viewed(
            REPO,
            deleted.clone(),
            Fingerprint {
                stat: None,
                content: ContentId::NoWorkingCopy,
            },
        );
        viewed.mark_viewed(
            REPO,
            present.clone(),
            fingerprint(stat(100, 11), "hello world"),
        );

        // The deleted file was restored.
        assert_eq!(
            viewed.check(REPO, &deleted, Some(stat(100, 11))),
            Check::Stale
        );
        assert!(!viewed.is_viewed(REPO, &deleted));

        // The present file was deleted.
        assert_eq!(viewed.check(REPO, &present, None), Check::Stale);
        assert!(!viewed.is_viewed(REPO, &present));
    }

    #[test]
    fn moving_head_drops_every_mark_in_that_repository_only() {
        let mut viewed = ViewedFiles::default();
        let path = repo_path("src/main.rs");
        let head = SharedString::from("aaaa111");
        let next_head = SharedString::from("bbbb222");

        assert!(!viewed.set_head(REPO, Some(head.clone())));
        assert!(!viewed.set_head(OTHER_REPO, Some(head.clone())));
        viewed.mark_viewed(
            REPO,
            path.clone(),
            fingerprint(stat(100, 11), "hello world"),
        );
        viewed.mark_viewed(
            OTHER_REPO,
            path.clone(),
            fingerprint(stat(100, 11), "hello world"),
        );

        // Re-reporting the same HEAD must not disturb anything.
        assert!(!viewed.set_head(REPO, Some(head)));
        assert!(viewed.is_viewed(REPO, &path));

        assert!(viewed.set_head(REPO, Some(next_head)));
        assert!(!viewed.is_viewed(REPO, &path));
        assert!(viewed.is_viewed(OTHER_REPO, &path));
    }

    #[test]
    fn marks_do_not_leak_between_repositories_sharing_a_path() {
        let mut viewed = ViewedFiles::default();
        let path = repo_path("src/main.rs");

        viewed.mark_viewed(
            REPO,
            path.clone(),
            fingerprint(stat(100, 11), "hello world"),
        );

        assert!(viewed.is_viewed(REPO, &path));
        assert!(!viewed.is_viewed(OTHER_REPO, &path));
        assert_eq!(
            viewed.check(OTHER_REPO, &path, Some(stat(100, 11))),
            Check::NotViewed
        );
    }

    #[test]
    fn leaving_the_changeset_drops_the_mark() {
        let mut viewed = ViewedFiles::default();
        let kept = repo_path("src/kept.rs");
        let dropped = repo_path("src/dropped.rs");
        viewed.mark_viewed(
            REPO,
            kept.clone(),
            fingerprint(stat(100, 11), "hello world"),
        );
        viewed.mark_viewed(
            REPO,
            dropped.clone(),
            fingerprint(stat(100, 11), "hello world"),
        );

        viewed.retain(REPO, |path| path == &kept);

        assert!(viewed.is_viewed(REPO, &kept));
        assert!(!viewed.is_viewed(REPO, &dropped));
    }
}
