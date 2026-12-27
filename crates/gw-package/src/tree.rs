use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use crate::error::{PackageError, Result};

/// Fixed deterministic timestamp (2020-01-01T00:00:00Z) used by default so the
/// same inputs always produce identical package bytes.
pub const DEFAULT_TIMESTAMP: u64 = 1_577_836_800;

/// Kind of filesystem entry stored inside a package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryKind {
    Directory,
    File(Vec<u8>),
    Symlink(String),
}

/// A single entry in a deterministic package file tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeEntry {
    /// Relative UTF-8 path using `/` separators, with no leading or trailing `/`.
    pub path: String,
    /// POSIX permission bits (lower 12 bits, e.g. `0o755`, `0o644`).
    pub mode: u16,
    /// Entry payload (directory, regular file bytes, or symlink target).
    pub kind: EntryKind,
    /// Extended attributes sorted by attribute name.
    pub xattrs: BTreeMap<String, Vec<u8>>,
}

/// Deterministic, validated in-memory representation of a directory or bundle tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileTree {
    /// Entries sorted lexicographically by `path`.
    pub entries: Vec<TreeEntry>,
}

impl FileTree {
    /// Create an empty tree.
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Collect a filesystem path (directory or single file) into a deterministic `FileTree`.
    ///
    /// If `include_root_name` is true, the root directory/file's own basename is kept
    /// as the top-level path prefix (e.g. `MyApp.app/...`). Otherwise, children of a
    /// directory are placed directly at the root of the tree.
    pub fn from_path(root: &Path, include_root_name: bool) -> Result<Self> {
        let meta = fs::symlink_metadata(root)
            .map_err(|e| PackageError::io(format!("stat {}", root.display()), e))?;

        let mut entries = Vec::new();
        if include_root_name {
            let root_name = root
                .file_name()
                .ok_or_else(|| {
                    PackageError::unsupported(format!("path {} has no basename", root.display()))
                })?
                .to_str()
                .ok_or_else(|| {
                    PackageError::unsupported(format!(
                        "non-UTF-8 path component in {}",
                        root.display()
                    ))
                })?
                .to_string();
            validate_component(&root_name)?;
            collect_entry(root, &root_name, &meta, &mut entries)?;
        } else if meta.is_dir() {
            collect_children(root, "", &mut entries)?;
        } else {
            return Err(PackageError::unsupported(format!(
                "expected directory at {}, got non-directory",
                root.display()
            )));
        }

        entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        let tree = Self { entries };
        tree.validate()?;
        Ok(tree)
    }

    /// Add a prefix (such as `"Payload"`) in front of every entry, inserting
    /// parent directory entries as needed.
    pub fn with_prefix(&self, prefix: &str) -> Result<Self> {
        validate_relative_path(prefix)?;
        let mut map: BTreeMap<String, TreeEntry> = BTreeMap::new();
        let mut accum = String::new();
        for part in prefix.split('/') {
            if !accum.is_empty() {
                accum.push('/');
            }
            accum.push_str(part);
            map.insert(
                accum.clone(),
                TreeEntry {
                    path: accum.clone(),
                    mode: 0o755,
                    kind: EntryKind::Directory,
                    xattrs: BTreeMap::new(),
                },
            );
        }
        for entry in &self.entries {
            let new_path = format!("{prefix}/{}", entry.path);
            let mut cloned = entry.clone();
            cloned.path = new_path.clone();
            map.insert(new_path, cloned);
        }
        let tree = Self {
            entries: map.into_values().collect(),
        };
        tree.validate()?;
        Ok(tree)
    }

    /// Validate all paths, modes, symlinks, and extended attributes in the tree.
    pub fn validate(&self) -> Result<()> {
        let mut kinds: BTreeMap<&str, bool> = BTreeMap::new();
        for entry in &self.entries {
            validate_relative_path(&entry.path)?;
            let is_dir = matches!(entry.kind, EntryKind::Directory);
            if kinds.insert(entry.path.as_str(), is_dir).is_some() {
                return Err(PackageError::unsupported(format!(
                    "duplicate path in tree: {}",
                    entry.path
                )));
            }
            if let EntryKind::Symlink(target) = &entry.kind
                && (target.is_empty() || target.contains('\0'))
            {
                return Err(PackageError::unsupported(format!(
                    "invalid symlink target for {}",
                    entry.path
                )));
            }
            for name in entry.xattrs.keys() {
                if name.is_empty() || name.contains('\0') {
                    return Err(PackageError::unsupported(format!(
                        "invalid xattr name on {}",
                        entry.path
                    )));
                }
            }
        }
        // Reject conflicting entry types where an ancestor of a path is a file or symlink.
        for entry in &self.entries {
            let mut prefix = entry.path.as_str();
            while let Some((parent, _)) = prefix.rsplit_once('/') {
                if let Some(&is_dir) = kinds.get(parent)
                    && !is_dir
                {
                    return Err(PackageError::unsupported(format!(
                        "path conflict: ancestor '{parent}' of '{}' is not a directory",
                        entry.path
                    )));
                }
                prefix = parent;
            }
        }
        Ok(())
    }

    /// Write this tree out to a directory on disk, restoring directories, files,
    /// symlinks, POSIX permissions, and extended attributes.
    pub fn write_to_dir(&self, dest: &Path) -> Result<()> {
        self.validate()?;
        let dest_clean = ensure_dest_real_dir(dest)?;
        let dest = dest_clean.as_path();

        // Create directories first, then files & symlinks, then apply directory
        // permissions/xattrs bottom-up so read-only directories don't block child creation.
        let mut deferred_dirs: Vec<&TreeEntry> = Vec::new();
        for entry in &self.entries {
            let target_path = dest.join(&entry.path);
            match &entry.kind {
                EntryKind::Directory => {
                    ensure_real_dir(dest, &entry.path)?;
                    deferred_dirs.push(entry);
                }
                EntryKind::File(data) => {
                    let (parent_rel, _) = split_parent_name(&entry.path);
                    ensure_real_dir(dest, parent_rel)?;
                    if let Ok(meta) = fs::symlink_metadata(&target_path) {
                        if meta.file_type().is_dir() {
                            return Err(PackageError::unsupported(format!(
                                "cannot overwrite existing directory {} with regular file",
                                target_path.display()
                            )));
                        }
                        // Unlink existing file or symlink so we never follow a symlink target.
                        fs::remove_file(&target_path).map_err(|e| {
                            PackageError::io(
                                format!("remove existing {}", target_path.display()),
                                e,
                            )
                        })?;
                    }
                    let mut file = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&target_path)
                        .map_err(|e| {
                            PackageError::io(format!("create file {}", target_path.display()), e)
                        })?;
                    file.write_all(data).map_err(|e| {
                        PackageError::io(format!("write file {}", target_path.display()), e)
                    })?;
                    // Apply xattrs while the file is still writable (mode 0600),
                    // then restore the entry's final POSIX permission bits.
                    apply_xattrs(&target_path, &entry.xattrs, false)?;
                    file.set_permissions(fs::Permissions::from_mode(u32::from(
                        entry.mode & 0o7777,
                    )))
                    .map_err(|e| PackageError::io(format!("chmod {}", target_path.display()), e))?;
                }
                EntryKind::Symlink(link_target) => {
                    let (parent_rel, _) = split_parent_name(&entry.path);
                    ensure_real_dir(dest, parent_rel)?;
                    if let Ok(meta) = fs::symlink_metadata(&target_path) {
                        if meta.file_type().is_dir() {
                            return Err(PackageError::unsupported(format!(
                                "cannot overwrite existing directory {} with symlink",
                                target_path.display()
                            )));
                        }
                        fs::remove_file(&target_path).map_err(|e| {
                            PackageError::io(
                                format!("remove existing {}", target_path.display()),
                                e,
                            )
                        })?;
                    }
                    std::os::unix::fs::symlink(link_target, &target_path).map_err(|e| {
                        PackageError::io(format!("symlink {}", target_path.display()), e)
                    })?;
                    if !entry.xattrs.is_empty() {
                        apply_xattrs(&target_path, &entry.xattrs, true)?;
                    }
                }
            }
        }

        // Apply directory xattrs and permissions in reverse order (deepest first).
        for entry in deferred_dirs.into_iter().rev() {
            let target_path = dest.join(&entry.path);
            let meta = fs::symlink_metadata(&target_path)
                .map_err(|e| PackageError::io(format!("stat {}", target_path.display()), e))?;
            if !meta.file_type().is_dir() {
                return Err(PackageError::unsupported(format!(
                    "expected real directory at {}",
                    target_path.display()
                )));
            }
            apply_xattrs(&target_path, &entry.xattrs, false)?;
            fs::set_permissions(
                &target_path,
                fs::Permissions::from_mode(u32::from(entry.mode & 0o7777)),
            )
            .map_err(|e| PackageError::io(format!("chmod {}", target_path.display()), e))?;
        }
        Ok(())
    }
}

/// Normalize `dest` (stripping trailing slashes / `.` so `lstat` does not follow a
/// trailing-slash symlink like `out/`), verify it is a real directory without traversing
/// symlinks, and create missing directory components safely.
fn ensure_dest_real_dir(dest: &Path) -> Result<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in dest.components() {
        clean.push(comp);
    }
    if clean.as_os_str().is_empty() {
        return Err(PackageError::unsupported(
            "destination path must not be empty",
        ));
    }

    // For relative destinations, verify every prefix component is a real directory
    // (never following symlinks anywhere in e.g. `out/`, `out/sub`, or `out/existing`).
    if clean.is_relative() {
        let mut cur = PathBuf::new();
        for comp in clean.components() {
            cur.push(comp);
            match comp {
                std::path::Component::CurDir | std::path::Component::ParentDir => continue,
                _ => {}
            }
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if !meta.file_type().is_dir() {
                        return Err(PackageError::unsupported(format!(
                            "destination {} is not a real directory",
                            cur.display()
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(&cur).map_err(|e| {
                        PackageError::io(format!("create dir {}", cur.display()), e)
                    })?;
                }
                Err(e) => {
                    return Err(PackageError::io(format!("stat {}", cur.display()), e));
                }
            }
        }
        return Ok(clean);
    }

    // For absolute destinations, walk up to the deepest existing ancestor so trailing
    // symlinks (like `/path/out/` or `/path/out/newsub`) are rejected while OS-level
    // root symlinks (like `/tmp` -> `/private/tmp` on macOS) still work.
    let mut missing_tail = Vec::new();
    let mut probe = clean.as_path();
    loop {
        match fs::symlink_metadata(probe) {
            Ok(meta) => {
                if !meta.file_type().is_dir() {
                    return Err(PackageError::unsupported(format!(
                        "destination {} is not a real directory",
                        probe.display()
                    )));
                }
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(name) = probe.file_name() {
                    missing_tail.push(name.to_os_string());
                    match probe.parent() {
                        Some(p) if !p.as_os_str().is_empty() => probe = p,
                        _ => {
                            return Err(PackageError::io(format!("stat {}", probe.display()), e));
                        }
                    }
                } else {
                    return Err(PackageError::io(format!("stat {}", probe.display()), e));
                }
            }
            Err(e) => {
                return Err(PackageError::io(format!("stat {}", probe.display()), e));
            }
        }
    }
    let mut create_cur = probe.to_path_buf();
    for name in missing_tail.into_iter().rev() {
        create_cur.push(name);
        fs::create_dir(&create_cur)
            .map_err(|e| PackageError::io(format!("create dir {}", create_cur.display()), e))?;
    }
    Ok(clean)
}

/// Ensure every component of `rel_dir` under `dest` is a real (non-symlink) directory.
fn ensure_real_dir(dest: &Path, rel_dir: &str) -> Result<()> {
    if rel_dir.is_empty() {
        return Ok(());
    }
    let mut cur = dest.to_path_buf();
    for part in rel_dir.split('/') {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if !meta.file_type().is_dir() {
                    return Err(PackageError::unsupported(format!(
                        "ancestor path {} exists and is not a real directory",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .map_err(|e| PackageError::io(format!("create dir {}", cur.display()), e))?;
            }
            Err(e) => {
                return Err(PackageError::io(format!("stat {}", cur.display()), e));
            }
        }
    }
    Ok(())
}

fn collect_children(dir: &Path, prefix: &str, entries: &mut Vec<TreeEntry>) -> Result<()> {
    let mut children = Vec::new();
    for item in
        fs::read_dir(dir).map_err(|e| PackageError::io(format!("read_dir {}", dir.display()), e))?
    {
        let item = item.map_err(|e| PackageError::io(format!("read_dir {}", dir.display()), e))?;
        let name = item.file_name().into_string().map_err(|_| {
            PackageError::unsupported(format!("non-UTF-8 entry in {}", dir.display()))
        })?;
        validate_component(&name)?;
        children.push((name, item.path()));
    }
    children.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    for (name, path) in children {
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| PackageError::io(format!("stat {}", path.display()), e))?;
        collect_entry(&path, &rel, &meta, entries)?;
    }
    Ok(())
}

fn collect_entry(
    fs_path: &Path,
    rel_path: &str,
    meta: &fs::Metadata,
    entries: &mut Vec<TreeEntry>,
) -> Result<()> {
    let ft = meta.file_type();
    if ft.is_fifo() || ft.is_socket() || ft.is_block_device() || ft.is_char_device() {
        return Err(PackageError::unsupported(format!(
            "special file type not supported: {}",
            fs_path.display()
        )));
    }

    let mode = (meta.mode() & 0o7777) as u16;
    if ft.is_symlink() {
        let target = fs::read_link(fs_path)
            .map_err(|e| PackageError::io(format!("read_link {}", fs_path.display()), e))?;
        let target_str = target.to_str().ok_or_else(|| {
            PackageError::unsupported(format!("non-UTF-8 symlink target at {}", fs_path.display()))
        })?;
        let xattrs = read_xattrs(fs_path, true)?;
        entries.push(TreeEntry {
            path: rel_path.to_string(),
            mode: if mode == 0 { 0o777 } else { mode },
            kind: EntryKind::Symlink(target_str.to_string()),
            xattrs,
        });
    } else if ft.is_dir() {
        let xattrs = read_xattrs(fs_path, false)?;
        entries.push(TreeEntry {
            path: rel_path.to_string(),
            mode,
            kind: EntryKind::Directory,
            xattrs,
        });
        collect_children(fs_path, rel_path, entries)?;
    } else if ft.is_file() {
        let data = fs::read(fs_path)
            .map_err(|e| PackageError::io(format!("read {}", fs_path.display()), e))?;
        let xattrs = read_xattrs(fs_path, false)?;
        entries.push(TreeEntry {
            path: rel_path.to_string(),
            mode,
            kind: EntryKind::File(data),
            xattrs,
        });
    } else {
        return Err(PackageError::unsupported(format!(
            "unknown file type at {}",
            fs_path.display()
        )));
    }
    Ok(())
}

fn read_xattrs(path: &Path, is_symlink: bool) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut map = BTreeMap::new();
    // On Linux, user.* xattrs are not permitted on symlinks and list_deref/list may return
    // EPERM/ENOTSUP; use `xattr::list` (which uses llistxattr, i.e. does not follow symlinks).
    let list = match xattr::list(path) {
        Ok(iter) => iter,
        Err(e)
            if is_symlink
                && matches!(e.raw_os_error(), Some(libc_e) if is_xattr_unsupported_errno(libc_e)) =>
        {
            return Ok(map);
        }
        Err(e) if matches!(e.raw_os_error(), Some(libc_e) if is_xattr_unsupported_errno(libc_e)) => {
            return Ok(map);
        }
        Err(e) => {
            return Err(PackageError::io(
                format!("list xattrs on {}", path.display()),
                e,
            ));
        }
    };

    for raw_name in list {
        let name = raw_name.into_string().map_err(|_| {
            PackageError::unsupported(format!("non-UTF-8 xattr name on {}", path.display()))
        })?;
        // Skip OS-internal Linux security/ACL attributes that are not user/Apple metadata.
        if is_os_internal_xattr(&name) {
            continue;
        }
        if let Some(val) = xattr::get(path, &name)
            .map_err(|e| PackageError::io(format!("get xattr {name} on {}", path.display()), e))?
        {
            map.insert(name, val);
        }
    }
    Ok(map)
}

fn apply_xattrs(path: &Path, xattrs: &BTreeMap<String, Vec<u8>>, is_symlink: bool) -> Result<()> {
    for (name, val) in xattrs {
        if let Err(e) = xattr::set(path, name, val) {
            // On Linux, non-root processes cannot set xattrs on symlinks (EPERM).
            if is_symlink && cfg!(target_os = "linux") {
                return Err(PackageError::unsupported(format!(
                    "cannot restore xattr '{name}' on symlink {} on Linux: {e}",
                    path.display()
                )));
            }
            return Err(PackageError::io(
                format!("set xattr '{name}' on {}", path.display()),
                e,
            ));
        }
    }
    Ok(())
}

fn is_os_internal_xattr(name: &str) -> bool {
    name.starts_with("security.selinux")
        || name.starts_with("system.posix_acl_")
        || name == "com.apple.provenance"
}

fn is_xattr_unsupported_errno(errno: i32) -> bool {
    // EOPNOTSUPP/ENOTSUP = 95 on Linux, 45 on macOS; EPERM = 1
    errno == 95 || errno == 45 || errno == 1
}

/// Validate a single path component (no slashes, NUL, `.` or `..`).
pub fn validate_component(comp: &str) -> Result<()> {
    if comp.is_empty() || comp == "." || comp == ".." || comp.contains('/') || comp.contains('\0') {
        return Err(PackageError::unsupported(format!(
            "invalid path component: {comp:?}"
        )));
    }
    Ok(())
}

/// Validate a normalized relative path (`a/b/c`).
pub fn validate_relative_path(path: &str) -> Result<()> {
    if path.is_empty() || path.starts_with('/') || path.ends_with('/') || path.contains('\0') {
        return Err(PackageError::unsupported(format!(
            "invalid relative path: {path:?}"
        )));
    }
    for comp in Path::new(path).components() {
        match comp {
            Component::Normal(s) => {
                let s = s.to_str().ok_or_else(|| {
                    PackageError::unsupported(format!("non-UTF-8 path: {path:?}"))
                })?;
                validate_component(s)?;
            }
            _ => {
                return Err(PackageError::unsupported(format!(
                    "disallowed path component in {path:?}"
                )));
            }
        }
    }
    Ok(())
}

/// Split a relative path into `(parent_dir, basename)`.
pub fn split_parent_name(path: &str) -> (&str, &str) {
    match path.rsplit_once('/') {
        Some((p, n)) => (p, n),
        None => ("", path),
    }
}
