//! Job records: from its plan until its final flush, every job that writes keeps a marker `<sid>` (its destination)
//! and `<sid>.files` (the files it planned) in a records folder. A record still there after a crash or restart means
//! those files may have the right size and time without their data (a power cut loses the OS write cache), so the
//! next job to the same destination re-sends them instead of trusting them. Used by the receiver for pushes (folder
//! next to its exe) and by the client for pulls (the user's state folder).
//!
//! "The same destination" is any spelling of it, and a job to a folder above or below a record's destination takes
//! the record's files that lie in its own folder (a repeat to `\\srv\share\Proj` after a cut-off
//! copy to `\\srv\share\proj`, or to its parent, trusted the zero-filled files). Names compare as the platform does:
//! case-folded on Windows.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

/// A record found on disk: job id and destination.
pub type Record = (String, String);

pub struct Records {
    dir: PathBuf,
}

/// The client's records folder: `%LOCALAPPDATA%\scopy\pending` on Windows, `$XDG_STATE_HOME/scopy/pending` or
/// `~/.local/state/scopy/pending` elsewhere — never inside the user's destination folder.
pub fn client_dir() -> PathBuf {
    let base = if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").or_else(|| std::env::var_os("APPDATA")).map(PathBuf::from)
    } else {
        std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("state")))
    };
    base.unwrap_or_else(std::env::temp_dir).join("scopy").join("pending")
}

impl Records {
    pub fn new(dir: PathBuf) -> Self {
        Records { dir }
    }

    fn files(&self, sid: &str) -> PathBuf {
        self.dir.join(format!("{sid}.files"))
    }

    /// The record must itself be on disk, or it is lost in exactly the crash it is for (measured: a hard reset of
    /// TEST-B 20 s into a transfer left the marker empty). Both files are synced before the call returns.
    pub fn write(&self, sid: &str, base: &Path, files: &[String]) -> io::Result<()> {
        crate::auth::as_service(|| self.write_as_me(sid, base, files))
    }

    fn write_as_me(&self, sid: &str, base: &Path, files: &[String]) -> io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        let mut list = BufWriter::new(fs::File::create(self.files(sid))?);
        for f in files {
            writeln!(list, "{f}")?;
        }
        list.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        let mut marker = fs::File::create(self.dir.join(sid))?;
        marker.write_all(base.display().to_string().as_bytes())?;
        marker.sync_all()
    }

    /// Replaces a record's file list crash-safely: a new file, synced, renamed over the old one (a crash leaves the
    /// old list or the new one, never an empty one).
    pub fn replace_list(&self, sid: &str, lines: &[&str]) -> io::Result<()> {
        crate::auth::as_service(|| self.replace_list_as_me(sid, lines))
    }

    fn replace_list_as_me(&self, sid: &str, lines: &[&str]) -> io::Result<()> {
        let path = self.files(sid);
        let tmp = path.with_extension("files.tmp");
        let mut f = fs::File::create(&tmp)?;
        f.write_all(lines.join("\n").as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    }

    pub fn drop_record(&self, sid: &str) {
        crate::auth::as_service(|| {
            let _ = fs::remove_file(self.dir.join(sid));
            let _ = fs::remove_file(self.files(sid));
        })
    }

    /// The records on disk, plus the ids of records that had to be removed because their destination was
    /// unreadable (a record written by 0.8.4 and lost in a hard reset kept its size but held only zero bytes).
    pub fn load(&self) -> (Vec<Record>, Vec<String>) {
        let (mut found, mut removed) = (Vec::new(), Vec::new());
        let Ok(dir) = fs::read_dir(&self.dir) else { return (found, removed) };
        for ent in dir.flatten() {
            let sid = ent.file_name().to_string_lossy().into_owned();
            if sid.contains('.') {
                continue; // a .files list; handled with its marker
            }
            let base = fs::read_to_string(ent.path()).unwrap_or_default();
            if base.trim_matches(|c: char| c.is_whitespace() || c == '\0').is_empty() {
                self.drop_record(&sid);
                removed.push(sid);
                continue;
            }
            found.push((sid, base));
        }
        (found, removed)
    }

    fn lines(&self, sid: &str) -> io::Result<String> {
        crate::auth::as_service(|| fs::read_to_string(self.files(sid)))
    }

    /// Files that the records may have left without their data in the destination `base`, as paths in it.
    pub fn suspects(&self, records: &[Record], base: &Path) -> HashSet<String> {
        let base = base.display().to_string();
        let mut out = HashSet::new();
        for (sid, b) in records {
            let Some(rel) = relate(b, &base) else { continue };
            if let Ok(text) = self.lines(sid) {
                out.extend(text.lines().filter(|l| !l.is_empty()).filter_map(|l| rel.to_job(l)));
            }
        }
        out
    }

    /// Renames and moves done in `base` (`from`, `to`, paths in it; a folder's move takes what is below it): the
    /// records name their files at the new paths, so a file an interrupted job may have left without its data stays
    /// suspect wherever it went, and is not settled as "gone" from its old path. A record for a
    /// folder below `base` whose file moves out of that folder becomes a record for `base` itself.
    pub fn follow_moves(&self, records: &mut Vec<Record>, base: &Path, moves: &[(String, String)]) {
        if moves.is_empty() {
            return;
        }
        let base_s = base.display().to_string();
        let mut rebased = Vec::new();
        records.retain(|(sid, b)| {
            let Some(rel) = relate(b, &base_s) else { return true };
            let Ok(text) = self.lines(sid) else { return true };
            let old: Vec<&str> = text.lines().filter(|l| !l.is_empty()).collect();
            // Each line in the job's frame, moved, and back in the record's frame (None: it left the record's folder).
            let new: Vec<(String, Option<String>)> = old
                .iter()
                .map(|l| match rel.to_job(l) {
                    Some(p) => {
                        let m = moved(&p, moves);
                        let back = if m == p { Some(l.to_string()) } else { rel.to_record(&m) };
                        (m, back)
                    }
                    None => (String::new(), Some(l.to_string())),
                })
                .collect();
            if new.iter().all(|(_, back)| back.is_some()) {
                if new.iter().zip(&old).any(|((_, n), o)| n.as_deref() != Some(*o)) {
                    let lines: Vec<&str> = new.iter().filter_map(|(_, n)| n.as_deref()).collect();
                    let _ = self.replace_list(sid, &lines);
                }
                return true;
            }
            // Only a record for a folder below the job's can lose a file to the outside: all of it maps into the job's
            // frame, so it is written again as a record for the job's folder (synced) before the old one goes. A crash
            // in between leaves both: the files are suspect twice, never not at all.
            let lines: Vec<&str> = new.iter().map(|(m, _)| m.as_str()).collect();
            let new_sid = format!("{sid}-m");
            if self.write(&new_sid, base, &lines.iter().map(|s| s.to_string()).collect::<Vec<_>>()).is_err() {
                let kept: Vec<&str> = new.iter().zip(&old).map(|((_, n), o)| n.as_deref().unwrap_or(o)).collect();
                let _ = self.replace_list(sid, &kept);
                return true;
            }
            self.drop_record(sid);
            rebased.push((new_sid, base_s.clone()));
            false
        });
        records.extend(rebased);
    }

    /// A job to `base` finished with everything on disk: the files it wrote (`covered`, paths in `base`) are good now.
    /// The records keep only what is still uncovered and go away when nothing is left. Returns the ids that went away.
    pub fn settle(&self, records: &mut Vec<Record>, base: &Path, covered: &HashSet<String>) -> Vec<String> {
        let base = base.display().to_string();
        let covered: HashSet<Cow<str>> = covered.iter().map(|p| fold(p)).collect();
        let mut settled = Vec::new();
        records.retain(|(sid, b)| {
            let Some(rel) = relate(b, &base) else { return true };
            let text = self.lines(sid).unwrap_or_default();
            let all: Vec<&str> = text.lines().filter(|l| !l.is_empty()).collect();
            let rest: Vec<&str> = all.iter().copied().filter(|l| !rel.to_job(l).is_some_and(|p| covered.contains(&fold(&p)))).collect();
            if rest.is_empty() {
                self.drop_record(sid);
                settled.push(sid.clone());
                false
            } else {
                if rest.len() != all.len() {
                    let _ = self.replace_list(sid, &rest);
                }
                true
            }
        });
        settled
    }
}

/// A name or path as the platform compares them: case-folded on Windows, as is elsewhere.
pub fn fold(p: &str) -> Cow<'_, str> {
    if cfg!(windows) {
        Cow::Owned(p.to_lowercase())
    } else {
        Cow::Borrowed(p)
    }
}

fn same(a: &str, b: &str) -> bool {
    a == b || (cfg!(windows) && a.to_lowercase() == b.to_lowercase())
}

/// Paths in the spelling a sync round knows them by (`known`): on Windows a record can name a file in another case
/// than the folder has it now (renamed only in case, or recorded for another spelling of a folder above it).
pub fn respell<'a>(paths: impl IntoIterator<Item = String>, known: impl IntoIterator<Item = &'a String>) -> HashSet<String> {
    if !cfg!(windows) {
        return paths.into_iter().collect();
    }
    let paths: Vec<String> = paths.into_iter().collect();
    if paths.is_empty() {
        return HashSet::new();
    }
    let mut exact = HashSet::new();
    let mut by_fold: HashMap<String, &String> = HashMap::new();
    for k in known {
        exact.insert(k.as_str());
        by_fold.entry(k.to_lowercase()).or_insert(k);
    }
    paths
        .into_iter()
        .map(|p| if exact.contains(p.as_str()) { p } else { by_fold.get(&p.to_lowercase()).map_or(p, |k| (*k).clone()) })
        .collect()
}

/// A destination as comparable parts: on Windows `\` and `/` alike and without the `\\?\` (`\\?\UNC\`) prefix, a UNC
/// path's server as one part `//server`, a Unix path's root as `/`. Empty and `.` parts are dropped.
fn parts(base: &str) -> Vec<String> {
    let mut s = if cfg!(windows) { base.replace('\\', "/") } else { base.to_string() };
    if cfg!(windows) {
        if let Some(r) = s.strip_prefix("//?/UNC/") {
            s = format!("//{r}");
        } else if let Some(r) = s.strip_prefix("//?/") {
            s = r.to_string();
        }
    }
    let mut out = Vec::new();
    let rest = if let Some(r) = s.strip_prefix("//").filter(|_| cfg!(windows)) {
        let (server, rest) = r.split_once('/').unwrap_or((r, ""));
        out.push(format!("//{server}"));
        rest
    } else if let Some(r) = s.strip_prefix('/') {
        out.push("/".to_string());
        r
    } else {
        s.as_str()
    };
    out.extend(rest.split('/').filter(|c| !c.is_empty() && *c != ".").map(str::to_string));
    out
}

/// How a record's destination relates to a job's.
#[derive(Debug, PartialEq)]
enum Rel {
    Same,
    /// The job's folder is below the record's, by these parts: the record's lines below them are the job's files.
    JobBelow(Vec<String>),
    /// The record's folder is below the job's, by these parts: all of the record's lines are the job's, below them.
    JobAbove(Vec<String>),
}

fn relate(record: &str, job: &str) -> Option<Rel> {
    let (r, j) = (parts(record), parts(job));
    let common = r.iter().zip(&j).take_while(|(a, b)| same(a, b)).count();
    match (common == r.len(), common == j.len()) {
        (true, true) => Some(Rel::Same),
        (true, false) => Some(Rel::JobBelow(j[common..].to_vec())),
        (false, true) => Some(Rel::JobAbove(r[common..].to_vec())),
        (false, false) => None,
    }
}

impl Rel {
    /// A record line as a path in the job's folder; None if the file is outside it.
    fn to_job(&self, line: &str) -> Option<String> {
        match self {
            Rel::Same => Some(line.to_string()),
            Rel::JobBelow(pre) => strip_parts(line, pre),
            Rel::JobAbove(pre) => Some(format!("{}/{line}", pre.join("/"))),
        }
    }

    /// A path in the job's folder as a record line; None if the file is outside the record's folder.
    fn to_record(&self, p: &str) -> Option<String> {
        match self {
            Rel::Same => Some(p.to_string()),
            Rel::JobBelow(pre) => Some(format!("{}/{p}", pre.join("/"))),
            Rel::JobAbove(pre) => strip_parts(p, pre),
        }
    }
}

/// `p` without its leading parts `pre` (names compared as the platform does); None if it is not below them.
fn strip_parts(p: &str, pre: &[String]) -> Option<String> {
    let mut it = p.split('/');
    for want in pre {
        if !it.next().is_some_and(|c| same(c, want)) {
            return None;
        }
    }
    let rest: Vec<&str> = it.collect();
    if rest.is_empty() {
        None
    } else {
        Some(rest.join("/"))
    }
}

/// A path after the moves, applied in order (as the receiver does them); names compared as the platform does.
fn moved(p: &str, moves: &[(String, String)]) -> String {
    let mut p = p.to_string();
    for (from, to) in moves {
        let mut it = p.split('/');
        if from.split('/').all(|f| it.next().is_some_and(|c| same(c, f))) {
            let rest: Vec<&str> = it.collect();
            p = if rest.is_empty() { to.clone() } else { format!("{to}/{}", rest.join("/")) };
        }
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_follow_renames_and_moves() {
        let dir = std::env::temp_dir().join(format!("scopy-records-moves-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let r = Records::new(dir.clone());
        let base = Path::new("D:\\data\\y");
        r.write("job1", base, &["docs/a.txt".into(), "docs2/b.txt".into(), "c.txt".into()]).unwrap();
        r.write("job2", Path::new("D:\\other"), &["docs/a.txt".into()]).unwrap();
        let (recs, _) = r.load();
        let mut recs = recs;
        // The folder docs is renamed (docs2 only shares its first letters), then c.txt moves into it.
        r.follow_moves(&mut recs, base, &[("docs".into(), "papers".into()), ("c.txt".into(), "papers/c.txt".into())]);
        let want: HashSet<String> = ["papers/a.txt", "docs2/b.txt", "papers/c.txt"].iter().map(|s| s.to_string()).collect();
        assert_eq!(r.suspects(&recs, base), want);
        assert_eq!(r.suspects(&recs, Path::new("D:\\other")), ["docs/a.txt".to_string()].into_iter().collect(), "another folder's record is left alone");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn records_survive_until_settled() {
        let dir = std::env::temp_dir().join(format!("scopy-records-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let r = Records::new(dir.clone());
        let base = Path::new("D:\\data\\x");
        r.write("job1", base, &["a.txt".into(), "b/c.txt".into()]).unwrap();
        fs::write(dir.join("broken"), [0u8; 11]).unwrap(); // a lost record: zero bytes
        let (mut recs, removed) = r.load();
        assert_eq!(recs, vec![("job1".to_string(), base.display().to_string())]);
        assert_eq!(removed, vec!["broken".to_string()]);
        assert_eq!(r.suspects(&recs, base).len(), 2);
        assert!(r.suspects(&recs, Path::new("D:\\other")).is_empty());
        // A later job covered only a.txt: the record keeps b/c.txt.
        assert!(r.settle(&mut recs, base, &["a.txt".to_string()].into_iter().collect()).is_empty());
        assert_eq!(r.suspects(&recs, base), ["b/c.txt".to_string()].into_iter().collect());
        // Then everything: the record goes away.
        assert_eq!(r.settle(&mut recs, base, &["b/c.txt".to_string()].into_iter().collect()), vec!["job1".to_string()]);
        assert!(recs.is_empty() && r.load().0.is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    fn set(v: &[&str]) -> HashSet<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// The same path on Windows and elsewhere.
    fn on(win: &'static str, unix: &'static str) -> &'static Path {
        Path::new(if cfg!(windows) { win } else { unix })
    }

    #[test]
    fn records_protect_any_spelling_and_the_folders_above_and_below() {
        let dir = std::env::temp_dir().join(format!("scopy-records-spelling-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let r = Records::new(dir.clone());
        let rec = on(r"\\srv\share\proj", "/srv/share/proj");
        r.write("job1", rec, &["a.txt".into(), "sub/b.txt".into(), "sub/deep/c.txt".into(), "other/d.txt".into()]).unwrap();
        let (mut recs, _) = r.load();
        let all = set(&["a.txt", "sub/b.txt", "sub/deep/c.txt", "other/d.txt"]);
        // Other spellings of the same folder.
        assert_eq!(r.suspects(&recs, on(r"\\?\UNC\srv\share\proj\", "/srv/share/./proj/")), all);
        if cfg!(windows) {
            assert_eq!(r.suspects(&recs, Path::new(r"\\SRV\Share\Proj")), all, "another case");
            assert_eq!(r.suspects(&recs, Path::new("//srv/share/proj")), all, "forward slashes");
        } else {
            assert!(r.suspects(&recs, Path::new("/srv/share/Proj")).is_empty(), "another folder on a case-sensitive system");
        }
        // A folder below, the folder above, a folder beside it.
        let below = on(r"\\srv\share\proj\sub", "/srv/share/proj/sub");
        assert_eq!(r.suspects(&recs, below), set(&["b.txt", "deep/c.txt"]));
        let above = on(r"\\srv\share", "/srv/share");
        assert_eq!(r.suspects(&recs, above), set(&["proj/a.txt", "proj/sub/b.txt", "proj/sub/deep/c.txt", "proj/other/d.txt"]));
        assert!(r.suspects(&recs, on(r"\\srv\share\projx", "/srv/share/projx")).is_empty());
        assert!(r.suspects(&recs, on(r"\\other\share\proj", "/other/share/proj")).is_empty());
        // A job below covers b.txt: the record keeps the rest. One above covers the rest (on Windows in another case).
        assert!(r.settle(&mut recs, below, &set(&["b.txt"])).is_empty());
        assert_eq!(r.suspects(&recs, rec), set(&["a.txt", "sub/deep/c.txt", "other/d.txt"]));
        let rest: &[&str] = if cfg!(windows) { &["PROJ/A.txt", "proj/Sub/deep/c.TXT", "proj/other/d.txt"] } else { &["proj/a.txt", "proj/sub/deep/c.txt", "proj/other/d.txt"] };
        assert_eq!(r.settle(&mut recs, above, &set(rest)), vec!["job1".to_string()]);
        assert!(recs.is_empty() && r.load().0.is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_moved_out_of_a_recorded_subfolder_stays_suspect() {
        let dir = std::env::temp_dir().join(format!("scopy-records-rebase-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let r = Records::new(dir.clone());
        let sub = on(r"D:\data\x\sub", "/data/x/sub");
        let base = on(r"D:\data\x", "/data/x");
        r.write("job1", sub, &["a.txt".into(), "b.txt".into()]).unwrap();
        let (mut recs, _) = r.load();
        // A sync of the folder above moves sub/a.txt out of sub: the record becomes one for that folder.
        r.follow_moves(&mut recs, base, &[("sub/a.txt".into(), "elsewhere/a.txt".into())]);
        assert_eq!(recs, vec![("job1-m".to_string(), base.display().to_string())]);
        assert_eq!(r.suspects(&recs, base), set(&["elsewhere/a.txt", "sub/b.txt"]));
        let (on_disk, _) = r.load();
        assert_eq!(on_disk, recs, "the old record is gone from disk, the new one is there");
        // A move inside the recorded folder keeps the record where it was.
        r.write("job2", sub, &["c.txt".into()]).unwrap();
        let (mut recs, _) = r.load();
        r.follow_moves(&mut recs, base, &[("sub/c.txt".into(), "sub/d/c.txt".into())]);
        assert_eq!(r.suspects(&recs, sub), set(&["b.txt", "d/c.txt"]), "b.txt from the rebased record, which covers sub too");
        assert!(recs.iter().any(|(s, _)| s == "job2"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn records_follow_a_rename_in_another_case() {
        if !cfg!(windows) {
            return;
        }
        let dir = std::env::temp_dir().join(format!("scopy-records-case-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let r = Records::new(dir.clone());
        let base = Path::new(r"D:\data\x");
        r.write("job1", base, &["Docs/A.txt".into()]).unwrap();
        let (mut recs, _) = r.load();
        r.follow_moves(&mut recs, base, &[("docs".into(), "papers".into())]);
        assert_eq!(r.suspects(&recs, base), set(&["papers/A.txt"]));
        // A sync round knows the file as papers/a.txt (renamed in case on the PC): the suspect takes that spelling.
        let known = ["papers/a.txt".to_string(), "other.txt".to_string()];
        assert_eq!(respell(r.suspects(&recs, base), known.iter()), set(&["papers/a.txt"]));
        fs::remove_dir_all(&dir).unwrap();
    }
}
