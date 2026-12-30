//! The few file operations guardia needs, done without following links and
//! without ever overwriting anything.

use crate::finding::hex;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Opens a regular file for reading and fails if the path contains a symbolic
/// link anywhere.
pub fn open_regular(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    // O_NONBLOCK: opening a named pipe must not hang.
    opts.custom_flags(libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    Ok(file)
}

/// Reads a whole file, refusing to go beyond `max` bytes.
pub fn read_limited(file: &mut File, max: u64) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    file.take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Err(io::Error::other("file too large"));
    }
    Ok(buf)
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

pub fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

/// Creates a private folder (only the current user can enter it). Refuses an
/// existing path that is a link, is not a folder or belongs to someone else.
pub fn private_dir(path: &Path) -> io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    b.mode(0o700);
    b.create(path)?;
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() {
        return Err(io::Error::other("guardia's own folder is not a plain folder"));
    }
    if meta.uid() != current_uid() {
        return Err(io::Error::other("guardia's own folder belongs to another user"));
    }
    if meta.mode() & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Writes `data` so that `path` holds either the old or the new content, even
/// after a crash.
pub fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    opts.mode(0o600);
    let mut f = opts.open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    sync_parent(path);
    Ok(())
}

fn sync_parent(path: &Path) {
    if let Some(Ok(d)) = path.parent().map(File::open) {
        let _ = d.sync_all();
    }
}

/// Moves a file and fails, changing nothing, if `to` already exists.
pub fn move_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    rename_exclusive(from, to)?;
    sync_parent(from);
    sync_parent(to);
    Ok(())
}

fn rename_exclusive(from: &Path, to: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let from = CString::new(from.as_os_str().as_bytes())?;
    let to = CString::new(to.as_os_str().as_bytes())?;
    // SAFETY: both pointers are valid NUL-terminated strings for the call.
    let r = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn current_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Whether the file has a macOS access control list on top of its mode bits.
pub fn has_acl(file: &File) -> bool {
    use std::os::fd::AsRawFd;
    extern "C" {
        fn acl_get_fd_np(fd: libc::c_int, kind: libc::c_uint) -> *mut libc::c_void;
        fn acl_free(obj: *mut libc::c_void) -> libc::c_int;
    }
    const ACL_TYPE_EXTENDED: libc::c_uint = 0x0000_0100;
    // SAFETY: the descriptor is open for the duration of the call; the result
    // is either null or an object that we free exactly once.
    unsafe {
        let acl = acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED);
        if acl.is_null() {
            return false;
        }
        acl_free(acl);
    }
    true
}
