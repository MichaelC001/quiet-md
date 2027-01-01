//! A code or text file read for its editor and written back as it was (T68): its encoding, byte order mark
//! and line ends kept, never over a change made elsewhere. The editor (src/editor/code) is the only writer; the
//! store lists these files and does not look inside (`doc_kind::is_code_name`).

use std::path::{Path, PathBuf};

/// The largest file opened: all of it is held, twice while it is saved.
pub const MOST_BYTES: u64 = 64 << 20;

/// How a file's text is written: found when it is read, used when it is saved.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Format { enc: Enc, bom: bool, pub crlf: bool }

#[derive(Clone, Copy, Debug, PartialEq)]
enum Enc { Utf8, Utf16Le, Utf16Be, Other(&'static encoding_rs::Encoding) }

impl Format {
    pub fn utf8(crlf: bool) -> Self { Format { enc: Enc::Utf8, bom: false, crlf } }
    /// The encoding's name (`UTF-8`, `GBK`, `UTF-16LE` …).
    pub fn encoding(&self) -> &'static str { match self.enc { Enc::Utf8 => "UTF-8", Enc::Utf16Le => "UTF-16LE", Enc::Utf16Be => "UTF-16BE", Enc::Other(e) => e.name() } }
}

/// The file as it was last read or written here: a save goes ahead only over this.
#[derive(Clone, Debug, PartialEq)]
pub struct Base { len: u64, sha: [u8; 20], mixed_org: Option<std::sync::Arc<str>> }

/// A file as its editor shows it: `\n` line ends, no byte order mark.
pub struct Loaded {
    pub text: String,
    pub format: Format,
    pub base: Base,
    /// Its bytes do not come back from the text (a wrong guess at the encoding, a torn file): shown, never written.
    pub lossy: bool,
}

#[derive(Debug, PartialEq)]
pub enum ReadError { Gone, TooBig, Binary, Other(String) }

#[derive(Debug, PartialEq)]
pub enum SaveError {
    /// The file is not what was read: changed by another program, or gone.
    Changed,
    /// A character the file's encoding does not have.
    Unmappable(char),
    Other(String),
}

fn sha(b: &[u8]) -> [u8; 20] { sha1_smol::Sha1::from(b).digest().bytes() }

/// Reads `path`; call it off the window's thread.
pub fn load(path: &Path) -> Result<Loaded, ReadError> {
    let meta = std::fs::metadata(path).map_err(|_| ReadError::Gone)?;
    if !meta.is_file() { return Err(ReadError::Gone) }
    if meta.len() > MOST_BYTES { return Err(ReadError::TooBig) }
    let bytes = std::fs::read(path).map_err(|e| if e.kind() == std::io::ErrorKind::NotFound { ReadError::Gone } else { ReadError::Other(e.to_string()) })?;
    let mut base = Base { len: bytes.len() as u64, sha: sha(&bytes), mixed_org: None };
    let (text, enc, bom) = decode(&bytes)?;
    // The majority line ending is the default for new lines.
    let (crlf, all) = (text.matches("\r\n").count(), text.matches('\n').count());
    let format = Format { enc, bom, crlf: crlf * 2 > all };
    // Check the original line ends too. Normalising mixed CRLF/LF should
    // neither hide invalid bytes nor make an otherwise good file read-only.
    let lossy = encode(&text, Format { crlf: false, ..format }).map_or(true, |b| b != bytes);
    if crlf != 0 && crlf != all && path.extension().is_some_and(|e| e.eq_ignore_ascii_case("org")) {
        base.mixed_org = Some(text.as_str().into());
    }
    let text = if crlf > 0 { text.replace("\r\n", "\n") } else { text };
    Ok(Loaded { text, format, base, lossy })
}

/// The first `most` bytes' text, cut at a line's end where there is one: for a card. `\n` line ends.
pub fn head(path: &Path, most: usize) -> Result<String, ReadError> {
    use std::io::Read as _;
    let other = |e: std::io::Error| ReadError::Other(e.to_string());
    let mut b = vec![];
    std::fs::File::open(path).map_err(other)?.take(most as u64 + 1).read_to_end(&mut b).map_err(other)?;
    if b.len() > most {
        b.truncate(most & !1);
        if !(b.starts_with(b"\xFF\xFE") || b.starts_with(b"\xFE\xFF")) {
            if let Some(i) = b.iter().rposition(|c| *c == b'\n') { b.truncate(i); }
            else if let Err(e) = std::str::from_utf8(&b) && e.error_len().is_none() { b.truncate(e.valid_up_to()); }
        }
    }
    Ok(decode(&b)?.0.replace("\r\n", "\n"))
}

/// The text of `b` in whichever encoding it is: an `.html` page not in UTF-8.
pub fn text_of(b: &[u8]) -> Option<String> { decode(b).ok().map(|d| d.0) }

fn decode(b: &[u8]) -> Result<(String, Enc, bool), ReadError> {
    if let Some(rest) = b.strip_prefix(b"\xEF\xBB\xBF") { return Ok((String::from_utf8_lossy(rest).into_owned(), Enc::Utf8, true)) }
    let wide = |rest: &[u8], le: bool| {
        let units: Vec<u16> = rest.chunks(2).map(|c| { let c = [c[0], *c.get(1).unwrap_or(&0)]; if le { u16::from_le_bytes(c) } else { u16::from_be_bytes(c) } }).collect();
        String::from_utf16_lossy(&units)
    };
    if let Some(rest) = b.strip_prefix(b"\xFF\xFE") { return Ok((wide(rest, true), Enc::Utf16Le, true)) }
    if let Some(rest) = b.strip_prefix(b"\xFE\xFF") { return Ok((wide(rest, false), Enc::Utf16Be, true)) }
    // a NUL near the start: a program, a picture, a binary property list
    if b[..b.len().min(8 << 10)].contains(&0) { return Err(ReadError::Binary) }
    if let Ok(s) = std::str::from_utf8(b) { return Ok((s.to_string(), Enc::Utf8, false)) }
    let mut d = chardetng::EncodingDetector::new(chardetng::Iso2022JpDetection::Deny);
    d.feed(b, true);
    let enc = d.guess(None, chardetng::Utf8Detection::Deny);
    Ok((enc.decode_without_bom_handling(b).0.into_owned(), Enc::Other(enc), false))
}

fn encode(text: &str, f: Format) -> Result<Vec<u8>, SaveError> {
    let text = if f.crlf { std::borrow::Cow::Owned(text.replace('\n', "\r\n")) } else { text.into() };
    Ok(match f.enc {
        Enc::Utf8 => { let mut v = if f.bom { b"\xEF\xBB\xBF".to_vec() } else { vec![] }; v.extend_from_slice(text.as_bytes()); v }
        Enc::Utf16Le => std::iter::once(0xFEFF).chain(text.encode_utf16()).flat_map(u16::to_le_bytes).collect(),
        Enc::Utf16Be => std::iter::once(0xFEFF).chain(text.encode_utf16()).flat_map(u16::to_be_bytes).collect(),
        Enc::Other(e) => {
            let (b, _, bad) = e.encode(&text);
            if bad { return Err(SaveError::Unmappable(text.chars().find(|c| e.encode(c.encode_utf8(&mut [0; 4])).2).unwrap_or('\u{FFFD}'))) }
            b.into_owned()
        }
    })
}

/// Whether the file is no longer what `base` says; a file only touched is not.
pub fn changed(path: &Path, base: &Base) -> bool {
    // Two writes in one filesystem tick can have the same size and modification time.
    let Ok(meta) = std::fs::metadata(path) else { return true };
    !meta.is_file() || meta.len() != base.len || disk_sha(path).ok() != Some(base.sha)
}

// Sample at most 4,064 borrowed lines, keeping both edges dense so a
// deletion at either end doesn't shift the first few untouched lines.
// Check uniqueness against *all* lines, including those between samples.
fn unique_anchors(old: &str, new: &str, prefix: usize, n: usize, m: usize) -> Vec<(usize, usize)> {
    let mut candidates = std::collections::HashMap::new();
    let stride = n.div_ceil(4000);
    let lines = old.lines().skip(prefix).take(n).enumerate();
    for (i, line) in lines.clone() {
        if i < 32 || n - i <= 32 || i.is_multiple_of(stride) {
            candidates.insert(line, (i, None));
        }
    }
    for (i, line) in lines {
        if candidates.get(line).is_some_and(|&(at, _)| at != i) { candidates.remove(line); }
    }
    for (j, line) in new.lines().skip(prefix).take(m).enumerate() {
        if let Some((_, at)) = candidates.get_mut(line) && at.replace(j).is_some() { candidates.remove(line); }
    }
    let mut pairs: Vec<_> = candidates.into_values().filter_map(|(i, at)| at.map(|j| (prefix + i, prefix + j))).collect();
    pairs.sort_unstable();
    // A move makes the order ambiguous. Never rewind the source iterator.
    if pairs.windows(2).any(|w| w[0].1 >= w[1].1) { pairs.clear(); }
    pairs
}

// One original separator per edited newline. Equal total counts can still
// hide an insertion and a deletion on opposite sides of unchanged lines.
fn ending_indices(old: &str, new: &str) -> impl Iterator<Item = usize> {
    let before = old.matches('\n').count();
    let after = new.matches('\n').count();
    let prefix = old.lines().zip(new.lines()).take(before.min(after)).take_while(|(a, b)| a == b).count();
    let tail = old.lines().rev().skip(usize::from(!old.ends_with('\n')))
        .zip(new.lines().rev().skip(usize::from(!new.ends_with('\n'))))
        .take(before.min(after) - prefix).take_while(|(a, b)| a == b).count();
    let (n, m) = (before - prefix - tail, after - prefix - tail);
    // Keep the quadratic preview table out of long editing spans.
    let mut anchors = Vec::new();
    if n != 0 && m != 0 && n.max(m) > 1200 {
        anchors = unique_anchors(old, new, prefix, n, m);
    } else if n != 0 && m != 0 {
        let a: Vec<_> = old.lines().skip(prefix).take(n).collect();
        let b: Vec<_> = new.lines().skip(prefix).take(m).collect();
        let dp = crate::lcs::lengths(&a, &b);
        let (mut i, mut j, w) = (0, 0, m + 1);
        while i < n && j < m {
            if a[i] == b[j] { anchors.push((prefix + i, prefix + j)); i += 1; j += 1; }
            else if dp[(i + 1) * w + j] >= dp[i * w + j + 1] { i += 1; }
            else { j += 1; }
        }
    }
    let mut anchors = anchors.into_iter().peekable();
    let mut cursor = prefix;
    (0..after).map(move |i| {
        if i < prefix { return i }
        if i >= after - tail { return before - (after - i) }
        let &(next, at) = anchors.peek().unwrap_or(&(before - tail, after - tail));
        if i == at { cursor = next + 1; anchors.next(); }
        else if cursor < next { cursor += 1; }
        cursor.saturating_sub(1)
    })
}

// Keep untouched Org drawers and source blocks byte-for-byte. Align the tail
// after inserted/deleted lines without allocating a table of every line.
fn org_endings(old: &str, text: &str, crlf: bool) -> String {
    let mut indices = ending_indices(old, text);
    let mut original = old.split_inclusive('\n');
    let mut cursor = 0;
    let mut ending = crlf;
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let Some(body) = line.strip_suffix('\n') else { out.push_str(line); break };
        if let Some(i) = indices.next() && i >= cursor {
            if let Some(s) = original.nth(i - cursor) { ending = s.ends_with("\r\n"); }
            cursor = i + 1;
        }
        out.push_str(body);
        if ending { out.push('\r'); }
        out.push('\n');
    }
    out
}

/// Writes `text` over the file, whole or not at all, keeping its permissions and, through a link, the
/// link. `base`: `None` writes whatever is there now (the person chose theirs over the other change).
pub fn save(path: &Path, text: &str, format: Format, base: Option<&Base>) -> Result<Base, SaveError> {
    let other = |e: std::io::Error| SaveError::Other(e.to_string());
    // Reject a missing or resized file early. Read its bytes only at publication.
    if let Some(b) = base && !std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() == b.len) { return Err(SaveError::Changed) }
    let mixed_org: Option<std::sync::Arc<str>> = base.and_then(|b| b.mixed_org.as_deref())
        .map(|old| org_endings(old, text, format.crlf).into());
    let bytes = match &mixed_org {
        Some(raw) => encode(raw, Format { crlf: false, ..format })?,
        None => encode(text, format)?,
    };
    let sha = sha(&bytes);
    // A missing file can be recreated, but never replace a dangling link with a file.
    let real = match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_symlink() => std::fs::canonicalize(path).map_err(other)?,
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(other(e)),
        _ => path.to_path_buf(),
    };
    let perms = std::fs::metadata(&real).ok().map(|m| m.permissions());
    if perms.as_ref().is_some_and(|p| p.readonly()) { return Err(other(std::io::ErrorKind::PermissionDenied.into())) }
    let mut tmp = real.clone().into_os_string();
    tmp.push(format!(".{}.tmp", uuid::Uuid::new_v4()));
    let tmp = PathBuf::from(tmp);
    let done = (|| {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(&bytes)?;
        if let Some(p) = perms { f.set_permissions(p)?; }
        f.sync_all()?;
        drop(f);
        Ok::<_, std::io::Error>(())
    })().map_err(other).and_then(|()| publish(&tmp, &real, base));
    if done.is_err() { let _ = std::fs::remove_file(&tmp); }
    done?;
    Ok(Base { len: bytes.len() as u64, sha, mixed_org })
}

// Do not allocate another file-sized buffer while both the original and edited text are live.
fn disk_sha(path: &Path) -> std::io::Result<[u8; 20]> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path)?.take(MOST_BYTES + 1);
    let mut h = sha1_smol::Sha1::new();
    let mut buf = [0; 32 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 { return Ok(h.digest().bytes()) }
        if file.limit() == 0 { return Err(std::io::ErrorKind::InvalidData.into()) }
        h.update(&buf[..n]);
    }
}

// Encoding and syncing the temporary file can take long enough for another
// editor to save. Check again just before publishing our version.
fn publish(tmp: &Path, real: &Path, base: Option<&Base>) -> Result<(), SaveError> {
    // Sync clients can preserve every timestamp and the length. Verify the bytes
    // again immediately before replacing the file.
    if base.is_some_and(|b| changed(real, b)) { return Err(SaveError::Changed) }
    std::fs::rename(tmp, real).map_err(|e| SaveError::Other(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(name: &str, b: &[u8]) -> (crate::vfs::TestDir, PathBuf) { let d = crate::vfs::TestDir::new("text-file"); std::fs::create_dir_all(d.path()).unwrap(); let p = d.path().join(name); std::fs::write(&p, b).unwrap(); (d, p) }

    #[test]
    fn long_edits_ignore_repeated_and_crossing_anchors() {
        let mut old: Vec<_> = (0..10_001).map(|i| format!("row {i}")).collect();
        old[100] = old[0].clone(); // repeated outside the sample
        let mut new = old.clone();
        new[200] = old[3].clone();
        let pairs = unique_anchors(&old.join("\n"), &new.join("\n"), 0, old.len(), new.len());
        assert!(pairs.len() <= 4064 && pairs.contains(&(6, 6)));
        assert!(pairs.iter().all(|&(i, _)| i != 0 && i != 3));
        assert!(unique_anchors("a\nb\n", "b\na\n", 0, 2, 2).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn save_refuses_an_atomic_replacement_of_equal_size_and_time() {
        let (_d, p) = at("notes.org", b"* TODO task");
        let original = load(&p).unwrap();
        let tmp = p.with_extension("tmp");
        std::fs::write(&tmp, b"* DONE task").unwrap();
        let time = std::fs::metadata(&p).unwrap().modified().unwrap();
        std::fs::File::options().write(true).open(&tmp).unwrap().set_modified(time).unwrap();
        std::fs::rename(&tmp, &p).unwrap();
        assert!(changed(&p, &original.base));
        assert_eq!(save(&p, "unsaved", original.format, Some(&original.base)), Err(SaveError::Changed));
        assert_eq!(std::fs::read(&p).unwrap(), b"* DONE task");
    }

    #[test]
    fn verify_the_last_partial_chunk_before_saving() {
        let mut bytes = vec![b'a'; 65537];
        let (_dir, p) = at("large.txt", &bytes);
        let original = load(&p).unwrap();
        let modified = std::fs::metadata(&p).unwrap().modified().unwrap();
        assert_eq!(disk_sha(&p).unwrap(), original.base.sha);
        bytes[65536] = b'b';
        std::fs::write(&p, &bytes).unwrap();
        std::fs::File::options().write(true).open(&p).unwrap().set_modified(modified).unwrap();
        assert_eq!(save(&p, "ours", original.format, Some(&original.base)), Err(SaveError::Changed));
        assert_eq!(std::fs::read(&p).unwrap(), bytes);
    }

    #[test]
    fn matching_metadata_cannot_authorize_overwriting_different_bytes() {
        let (dir, p) = at("notes.org", b"* TODO task");
        let original = load(&p).unwrap();
        let modified = std::fs::metadata(&p).unwrap().modified().unwrap();
        std::fs::write(&p, b"* DONE task").unwrap();
        // Model a drive reporting the same metadata for both revisions.
        std::fs::File::options().write(true).open(&p).unwrap().set_modified(modified).unwrap();
        assert_eq!(save(&p, "ours", original.format, Some(&original.base)), Err(SaveError::Changed));
        assert_eq!(std::fs::read(&p).unwrap(), b"* DONE task");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        save(&p, "chosen", original.format, None).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"chosen");
    }

    #[test]
    fn a_second_editor_saved_while_the_temporary_file_was_written() {
        let (_d, p) = at("notes.org", b"* TODO task");
        let original = load(&p).unwrap();
        let tmp = p.with_extension("tmp");
        std::fs::write(&tmp, "ours").unwrap();
        std::fs::write(&p, "external changes").unwrap();
        assert_eq!(publish(&tmp, &p, Some(&original.base)), Err(SaveError::Changed));
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "external changes");
        assert_eq!(std::fs::read_to_string(tmp).unwrap(), "ours");
    }

    #[test]
    fn long_org_edits_preserve_mixed_endings_in_both_directions() {
        let mut body = String::new();
        for i in 0..10_000 {
            body.push_str(&format!("row {i}{}", if i % 2 == 0 { "\r\n" } else { "\n" }));
        }
        let first = format!("{body}remove\n");
        let second = format!("intro\r\n{body}");
        let (_d, path) = at("long.org", first.as_bytes());
        for expected in [&second, &first] {
            let file = load(&path).unwrap();
            save(&path, &expected.replace("\r\n", "\n"), file.format, Some(&file.base)).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), expected.as_bytes());
        }
    }

    #[test]
    fn org_insert_and_delete_keep_unedited_lines_between_changes() {
        let original = "* TODO task\r\n:PROPERTIES:\n:ID: 123\r\n:END:\nremove\r\n#+begin_src text\npreserve  \r\n#+end_src\n";
        let (_d, path) = at("note.org", original.as_bytes());
        let file = load(&path).unwrap();
        let edited = file.text.replace(":PROPERTIES:", "intro\n:PROPERTIES:").replace("remove\n", "");
        let expected = original.replace(":PROPERTIES:", "intro\r\n:PROPERTIES:").replace("remove\r\n", "");
        save(&path, &edited, file.format, Some(&file.base)).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), expected.as_bytes());
    }

    #[test]
    fn org_prose_edits_keep_drawers_dates_links_and_source_bytes() {
        let original = concat!("\u{feff}* TODO [#A] 计划 :work:\r\n",
            "SCHEDULED: <2026-12-28 Mon> DEADLINE: <2026-12-29 Tue>\n",
            ":PROPERTIES:\r\n:ID: note-1\n:END:\r\n",
            "普通文字  \n[[file:other.org::*目标][链接]]\r\n",
            "#+begin_src python :results output\n\tprint('保留')  \r\n#+end_src");
        let (_d, path) = at("task.ORG", original.as_bytes());
        let file = load(&path).unwrap();
        assert!(!file.lossy);
        let mut base = file.base;
        for prose in ["修改文字", "修改文字\n新增行", "普通文字"] {
            let text = file.text.replace("普通文字", prose);
            base = save(&path, &text, file.format, Some(&base)).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), original.replace("普通文字", prose).as_bytes());
            assert_eq!(load(&path).unwrap().text, text);
        }
    }

    /// Every encoding, mark and line end comes back byte for byte, and an edit changes only its own words.
    #[test]
    fn a_file_is_written_as_it_was() {
        let gbk = encoding_rs::GBK.encode("第一行，中文内容的说明文档\r\n第二行，还是中文\r\n").0.into_owned();
        let wide: Vec<u8> = std::iter::once(0xFEFF).chain("甲\r\nb".encode_utf16()).flat_map(u16::to_le_bytes).collect();
        for (b, enc, crlf) in [(&b"a\nb\n"[..], "UTF-8", false), (b"\xEF\xBB\xBFa\r\nb", "UTF-8", true), (&gbk, "GBK", true), (&wide, "UTF-16LE", true), (b"", "UTF-8", false), (b"no end", "UTF-8", false)] {
            let (_d, p) = at("a.txt", b);
            let l = load(&p).unwrap();
            assert_eq!((l.format.encoding(), l.format.crlf, l.lossy), (enc, crlf, false));
            assert!(!l.text.contains('\r'));
            let base = save(&p, &l.text, l.format, Some(&l.base)).unwrap();
            assert_eq!(std::fs::read(&p).unwrap(), b);
            save(&p, &format!("{}x", l.text), l.format, Some(&base)).unwrap();
            assert!(std::fs::read(&p).unwrap().starts_with(b));
        }
    }

    #[test]
    fn same_size_and_time_do_not_hide_an_external_edit() {
        let (_d, p) = at("a.rs", b"one\n");
        let time = std::fs::metadata(&p).unwrap().modified().unwrap();
        let l = load(&p).unwrap();
        std::fs::write(&p, "two\n").unwrap();
        std::fs::File::options().write(true).open(&p).unwrap().set_modified(time).unwrap();
        assert!(changed(&p, &l.base));
        assert_eq!(save(&p, "mine\n", l.format, Some(&l.base)), Err(SaveError::Changed));
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "two\n");
        std::fs::write(&p, "one\n").unwrap();
        assert!(!changed(&p, &l.base));
    }

    /// Changed by another program since it was read: not written over, unless asked to.
    #[test]
    fn a_change_made_elsewhere_is_kept() {
        let (_d, p) = at("a.rs", b"one\n");
        let l = load(&p).unwrap();
        std::fs::write(&p, "two two\n").unwrap();
        assert_eq!(save(&p, "mine\n", l.format, Some(&l.base)), Err(SaveError::Changed));
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "two two\n");
        save(&p, "mine\n", l.format, None).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "mine\n");
        std::fs::remove_file(&p).unwrap();
        assert_eq!(save(&p, "mine\n", l.format, Some(&l.base)), Err(SaveError::Changed), "one deleted does not come back by itself");
    }

    #[test]
    fn not_text_and_not_in_the_encoding() {
        let (_d, p) = at("a.txt", b"\x7fELF\0\0\0");
        assert_eq!(load(&p).err(), Some(ReadError::Binary));
        let gbk = encoding_rs::GBK.encode("第一行，中文内容的说明文档\n").0.into_owned();
        let (_d, p) = at("b.txt", &gbk);
        let l = load(&p).unwrap();
        assert_eq!(save(&p, "表情😀", l.format, Some(&l.base)), Err(SaveError::Unmappable('😀')));
        assert_eq!(std::fs::read(&p).unwrap(), gbk);
        assert_eq!(load(&p.with_file_name("none.txt")).err(), Some(ReadError::Gone));
    }

    #[test]
    fn mixed_line_ends_do_not_mask_a_lossy_decode() {
        for (bytes, lossy) in [
            (&b"\xef\xbb\xbfhello\r\nworld\n"[..], false),
            (b"\xef\xbb\xbfhello\r\nworld\n\xff", true),
            (b"\xff\xfea\0\r\0\n\0b\0\n\0x", true),
        ] {
            let (_d, p) = at("mixed.txt", bytes);
            assert_eq!(load(&p).unwrap().lossy, lossy);
        }
    }

    #[cfg(unix)]
    #[test]
    fn forcing_a_save_never_replaces_a_broken_link() {
        let (d, p) = at("source.txt", b"original");
        let link = d.path().join("linked.txt");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        let l = load(&link).unwrap();
        std::fs::remove_file(&p).unwrap();
        assert_eq!(save(&link, "mine", l.format, Some(&l.base)), Err(SaveError::Changed));
        assert!(matches!(save(&link, "mine", l.format, None), Err(SaveError::Other(_))));
        assert_eq!(std::fs::read_link(&link).unwrap(), p);
        assert!(!p.exists());
    }

    #[cfg(unix)]
    #[test]
    fn links_and_permissions_stay() {
        use std::os::unix::fs::PermissionsExt as _;
        let (d, p) = at("run.sh", b"echo 1\n");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = d.path().join("link.sh");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        let l = load(&link).unwrap();
        save(&link, "echo 2\n", l.format, Some(&l.base)).unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!((std::fs::read_to_string(&p).unwrap().as_str(), std::fs::metadata(&p).unwrap().permissions().mode() & 0o777), ("echo 2\n", 0o755));
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 2, "no temporary file left");
    }
}
