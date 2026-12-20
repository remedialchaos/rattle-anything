use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::OsString,
    fmt::Write as _,
    fs::{self, DirBuilder, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{self, Command},
};

#[derive(Debug, Clone, Copy)]
pub struct AssetEntry {
    pub rel_path: &'static str,
    pub offset: usize,
    pub len: usize,
    pub sha256: &'static str,
}

include!(concat!(env!("OUT_DIR"), "/assets_table.rs"));

const BLOB: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/assets.blob"));

/// Fixed cleanup bootstrap used only for ephemeral minimal-env launches so `.exec()`
/// preserves signal delivery (`SIGTERM`/`SIGINT`), exit status, and stdio intact.
const EPHEMERAL_BOOT: &str = concat!(
    "import runpy, shutil, sys\n",
    "guard = sys.argv.pop(1)\n",
    "sys.argv = sys.argv[1:]\n",
    "try:\n",
    "    runpy.run_path(sys.argv[0], run_name='__main__')\n",
    "finally:\n",
    "    shutil.rmtree(guard, ignore_errors=True)\n",
);

#[derive(Debug, Clone)]
pub struct AssetEnv {
    pub current_exe: PathBuf,
    pub data_dir: Option<OsString>,
    pub xdg_data_home: Option<OsString>,
    pub xdg_cache_home: Option<OsString>,
    pub xdg_runtime_dir: Option<OsString>,
    pub home: Option<OsString>,
    pub temp_dir: PathBuf,
}

impl AssetEnv {
    pub fn from_process() -> Result<Self, String> {
        let current_exe =
            env::current_exe().map_err(|e| format!("cannot locate current executable: {e}"))?;
        Ok(Self {
            current_exe,
            data_dir: env::var_os("RATTLE_ANYTHING_DATA_DIR"),
            xdg_data_home: env::var_os("XDG_DATA_HOME"),
            xdg_cache_home: env::var_os("XDG_CACHE_HOME"),
            xdg_runtime_dir: env::var_os("XDG_RUNTIME_DIR"),
            home: env::var_os("HOME"),
            temp_dir: env::temp_dir(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssetSource {
    DataDir,
    Installed,
    XdgData,
    Cached,
    Embedded,
    Invalid,
}

impl AssetSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DataDir => "data-dir",
            Self::Installed => "installed",
            Self::XdgData => "xdg-data",
            Self::Cached => "cached",
            Self::Embedded => "embedded",
            Self::Invalid => "invalid",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AssetInspection {
    pub ok: bool,
    pub source: AssetSource,
    pub path: Option<PathBuf>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone)]
pub enum ResolvedAssets {
    Persistent(PathBuf),
    Ephemeral {
        guard_dir: PathBuf,
        bundle_dir: PathBuf,
    },
}

pub fn interfaces_json() -> &'static str {
    let entry = ASSETS
        .iter()
        .find(|e| e.rel_path == "feasibility/rattle/interfaces.json")
        .expect("embedded interfaces.json");
    let slice = &BLOB[entry.offset..entry.offset + entry.len];
    std::str::from_utf8(slice).expect("utf-8 interfaces.json")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn current_euid() -> Result<u32, String> {
    fs::metadata("/proc/self")
        .map(|m| m.uid())
        .map_err(|e| format!("cannot determine effective UID from /proc/self: {e}"))
}

fn root_dir_uid() -> Result<u32, String> {
    fs::metadata("/")
        .map(|m| m.uid())
        .map_err(|e| format!("cannot stat root directory '/': {e}"))
}

fn check_ancestor_meta(uid: u32, mode: u32, euid: u32, root_uid: u32) -> Result<(), String> {
    if uid != euid && uid != 0 && uid != root_uid {
        return Err(format!("ancestor directory owned by untrusted uid {uid}"));
    }
    if mode & 0o002 != 0 && mode & 0o1000 == 0 {
        return Err("ancestor directory is world-writable without sticky bit".into());
    }
    Ok(())
}

fn check_dir_meta(
    path: &Path,
    meta: &fs::Metadata,
    euid: u32,
    strict_private: bool,
) -> Result<(), String> {
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!("expected real directory at {}", path.display()));
    }
    let uid = meta.uid();
    let mode = meta.mode();
    if strict_private {
        if uid != euid {
            return Err(format!(
                "private directory {} owned by uid {uid}, expected {euid}",
                path.display()
            ));
        }
        if mode & 0o077 != 0 {
            return Err(format!(
                "private directory {} must be mode 0700 (found {:04o})",
                path.display(),
                mode & 0o7777
            ));
        }
    } else {
        if uid != euid && uid != 0 {
            return Err(format!(
                "directory {} owned by untrusted uid {uid}",
                path.display()
            ));
        }
        if mode & 0o022 != 0 {
            return Err(format!(
                "directory {} must not be group- or world-writable (found {:04o})",
                path.display(),
                mode & 0o7777
            ));
        }
    }
    Ok(())
}

fn check_file_meta(
    path: &Path,
    meta: &fs::Metadata,
    euid: u32,
    strict_private: bool,
) -> Result<(), String> {
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!("expected regular file at {}", path.display()));
    }
    if meta.nlink() != 1 {
        return Err(format!(
            "refusing hardlinked asset file {} (nlink={})",
            path.display(),
            meta.nlink()
        ));
    }
    let uid = meta.uid();
    let mode = meta.mode();
    if strict_private {
        if uid != euid {
            return Err(format!(
                "private asset file {} owned by uid {uid}, expected {euid}",
                path.display()
            ));
        }
        if mode & 0o077 != 0 {
            return Err(format!(
                "private asset file {} has unsafe permissions {:04o}",
                path.display(),
                mode & 0o7777
            ));
        }
    } else {
        if uid != euid && uid != 0 {
            return Err(format!(
                "asset file {} owned by untrusted uid {uid}",
                path.display()
            ));
        }
        if mode & 0o022 != 0 {
            return Err(format!(
                "asset file {} must not be group- or world-writable (found {:04o})",
                path.display(),
                mode & 0o7777
            ));
        }
    }
    Ok(())
}

fn check_canonical_ancestors(start: &Path, euid: u32, root_uid: u32) -> Result<(), String> {
    let mut cur = Some(start);
    while let Some(anc) = cur {
        let meta = fs::symlink_metadata(anc)
            .map_err(|e| format!("cannot stat ancestor {}: {e}", anc.display()))?;
        check_ancestor_meta(meta.uid(), meta.mode(), euid, root_uid)
            .map_err(|msg| format!("{msg}: {}", anc.display()))?;
        cur = anc.parent();
    }
    Ok(())
}

pub fn verify_bundle_dir(bundle_dir: &Path, strict_private: bool) -> Result<PathBuf, String> {
    let euid = current_euid()?;
    let root_uid = root_dir_uid()?;

    let bundle_meta = fs::symlink_metadata(bundle_dir)
        .map_err(|e| format!("cannot stat asset bundle {}: {e}", bundle_dir.display()))?;
    check_dir_meta(bundle_dir, &bundle_meta, euid, strict_private)?;

    let parent = bundle_dir
        .parent()
        .ok_or_else(|| format!("asset bundle {} has no parent", bundle_dir.display()))?;
    let parent_meta = fs::symlink_metadata(parent)
        .map_err(|e| format!("cannot stat asset parent {}: {e}", parent.display()))?;
    check_dir_meta(parent, &parent_meta, euid, strict_private)?;

    let canonical = fs::canonicalize(bundle_dir).map_err(|e| {
        format!(
            "cannot canonicalize asset bundle {}: {e}",
            bundle_dir.display()
        )
    })?;
    let canon_parent = canonical.parent().ok_or_else(|| {
        format!(
            "canonical asset bundle {} has no parent",
            canonical.display()
        )
    })?;
    if let Some(grandparent) = canon_parent.parent() {
        check_canonical_ancestors(grandparent, euid, root_uid)?;
    }

    let mut expected_files: BTreeMap<&str, &AssetEntry> = BTreeMap::new();
    let mut expected_dirs: BTreeSet<String> = BTreeSet::new();
    for entry in ASSETS {
        expected_files.insert(entry.rel_path, entry);
        let mut p = Path::new(entry.rel_path).parent();
        while let Some(dir) = p {
            if let Some(s) = dir.to_str()
                && !s.is_empty()
            {
                expected_dirs.insert(s.to_string());
            }
            p = dir.parent();
        }
    }

    let mut verified_count = 0usize;
    let mut stack = vec![canonical.clone()];
    while let Some(dir) = stack.pop() {
        let rd = fs::read_dir(&dir)
            .map_err(|e| format!("cannot read asset directory {}: {e}", dir.display()))?;
        for item in rd {
            let item = item.map_err(|e| format!("dir entry error in {}: {e}", dir.display()))?;
            let path = item.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
            let rel = path
                .strip_prefix(&canonical)
                .map_err(|_| format!("path escaped bundle: {}", path.display()))?
                .to_str()
                .ok_or_else(|| format!("non-UTF-8 path in bundle: {}", path.display()))?;
            if meta.file_type().is_symlink() {
                return Err(format!("symlink refused inside asset bundle: {rel}"));
            }
            if meta.file_type().is_dir() {
                if !expected_dirs.contains(rel) {
                    return Err(format!("unexpected directory inside asset bundle: {rel}"));
                }
                check_dir_meta(&path, &meta, euid, strict_private)?;
                stack.push(path);
            } else if meta.file_type().is_file() {
                check_file_meta(&path, &meta, euid, strict_private)?;
                let Some(expected) = expected_files.get(rel) else {
                    return Err(format!("unexpected file inside asset bundle: {rel}"));
                };
                if meta.len() != expected.len as u64 {
                    return Err(format!(
                        "asset size mismatch for {rel}: expected {} bytes, found {}",
                        expected.len,
                        meta.len()
                    ));
                }
                let bytes =
                    fs::read(&path).map_err(|e| format!("cannot read asset file {rel}: {e}"))?;
                if bytes.len() != expected.len || sha256_hex(&bytes) != expected.sha256 {
                    return Err(format!("asset digest mismatch for {rel}"));
                }
                verified_count += 1;
            } else {
                return Err(format!("special file refused inside asset bundle: {rel}"));
            }
        }
    }

    if verified_count != ASSETS.len() {
        return Err(format!(
            "incomplete asset bundle at {}: verified {verified_count} of {} files",
            canonical.display(),
            ASSETS.len()
        ));
    }

    Ok(canonical)
}

fn abs_env_path(val: Option<&OsString>) -> Option<PathBuf> {
    let raw = val?;
    if raw.is_empty() {
        return None;
    }
    let path = PathBuf::from(raw);
    path.is_absolute().then_some(path)
}

fn check_data_root(root: &Path, explicit: bool) -> Result<Option<PathBuf>, String> {
    if explicit && !root.is_absolute() {
        return Err(format!(
            "RATTLE_ANYTHING_DATA_DIR must be an absolute path: {}",
            root.display()
        ));
    }
    match fs::symlink_metadata(root) {
        Err(e)
            if e.kind() == io::ErrorKind::NotFound
                || (!explicit
                    && (e.kind() == io::ErrorKind::NotADirectory
                        || e.raw_os_error() == Some(20))) =>
        {
            if explicit {
                return Err(format!(
                    "RATTLE_ANYTHING_DATA_DIR {} does not exist; install with: rattle-anything assets install {}",
                    root.display(),
                    root.display()
                ));
            }
            return Ok(None);
        }
        Err(e) => {
            return Err(format!(
                "cannot stat asset data directory {}: {e}",
                root.display()
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "refusing symlinked or non-directory asset root {}",
                    root.display()
                ));
            }
        }
    }

    let bundle = root.join(BUNDLE_ID);
    match fs::symlink_metadata(&bundle) {
        Ok(_) => verify_bundle_dir(&bundle, false).map(Some).map_err(|msg| {
            format!(
                "invalid asset bundle at {}: {msg}; inspect or reinstall this directory",
                bundle.display()
            )
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if explicit {
                return Err(format!(
                    "missing asset bundle {BUNDLE_ID} under {}; install with: rattle-anything assets install {}",
                    root.display(),
                    root.display()
                ));
            }
            if fs::symlink_metadata(root.join("feasibility")).is_ok()
                || fs::symlink_metadata(root.join(MANIFEST_PATH)).is_ok()
            {
                return Err(format!(
                    "unversioned or mismatched asset directory {} (expected subdirectory {BUNDLE_ID})",
                    root.display()
                ));
            }
            Ok(None)
        }
        Err(e) => Err(format!(
            "cannot stat asset bundle {}: {e}",
            bundle.display()
        )),
    }
}

fn exe_data_roots(current_exe: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(exe_dir) = current_exe.parent() {
        if let Some(prefix) = exe_dir.parent() {
            roots.push(prefix.join("share").join("rattle-anything"));
        }
        let flat = exe_dir.join("share").join("rattle-anything");
        if !roots.contains(&flat) {
            roots.push(flat);
        }
    }
    roots
}

fn xdg_data_root(env: &AssetEnv) -> Option<PathBuf> {
    if let Some(xdg) = abs_env_path(env.xdg_data_home.as_ref()) {
        return Some(xdg.join("rattle-anything"));
    }
    abs_env_path(env.home.as_ref()).map(|h| h.join(".local/share/rattle-anything"))
}

enum CacheBase {
    XdgCache(PathBuf),
    HomeCache { home: PathBuf, cache: PathBuf },
    Runtime(PathBuf),
}

impl CacheBase {
    fn base_dir(&self) -> &Path {
        match self {
            Self::XdgCache(p) | Self::HomeCache { cache: p, .. } | Self::Runtime(p) => p,
        }
    }
}

fn cache_bases(env: &AssetEnv) -> Vec<CacheBase> {
    let mut bases = Vec::new();
    if let Some(xdg) = abs_env_path(env.xdg_cache_home.as_ref()) {
        bases.push(CacheBase::XdgCache(xdg));
    } else if let Some(home) = abs_env_path(env.home.as_ref()) {
        let cache = home.join(".cache");
        bases.push(CacheBase::HomeCache { home, cache });
    }
    if let Some(rt) = abs_env_path(env.xdg_runtime_dir.as_ref()) {
        bases.push(CacheBase::Runtime(rt));
    }
    bases
}

fn inspect_installed(env: &AssetEnv) -> Result<Option<(AssetSource, PathBuf)>, String> {
    if let Some(raw) = env.data_dir.as_ref()
        && !raw.is_empty()
    {
        let root = PathBuf::from(raw);
        let path = check_data_root(&root, true)?
            .ok_or_else(|| format!("missing asset bundle under {}", root.display()))?;
        return Ok(Some((AssetSource::DataDir, path)));
    }
    for root in exe_data_roots(&env.current_exe) {
        if let Some(path) = check_data_root(&root, false)? {
            return Ok(Some((AssetSource::Installed, path)));
        }
    }
    if let Some(root) = xdg_data_root(env)
        && let Some(path) = check_data_root(&root, false)?
    {
        return Ok(Some((AssetSource::XdgData, path)));
    }
    Ok(None)
}

fn inspect_cache(env: &AssetEnv) -> Result<Option<PathBuf>, String> {
    let euid = current_euid()?;
    for base in cache_bases(env) {
        let app_dir = base.base_dir().join("rattle-anything");
        match fs::symlink_metadata(&app_dir) {
            Err(e) if is_cache_fallthrough(&e) => continue,
            Err(e) => return Err(format!("cannot stat cache dir {}: {e}", app_dir.display())),
            Ok(meta) => check_dir_meta(&app_dir, &meta, euid, true)?,
        }
        let assets_dir = app_dir.join("assets");
        match fs::symlink_metadata(&assets_dir) {
            Err(e) if is_cache_fallthrough(&e) => continue,
            Err(e) => {
                return Err(format!(
                    "cannot stat cache dir {}: {e}",
                    assets_dir.display()
                ));
            }
            Ok(meta) => check_dir_meta(&assets_dir, &meta, euid, true)?,
        }
        let bundle = assets_dir.join(BUNDLE_ID);
        match fs::symlink_metadata(&bundle) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "cannot stat cache bundle {}: {e}",
                    bundle.display()
                ));
            }
            Ok(_) => {
                let canon = verify_bundle_dir(&bundle, true).map_err(|msg| {
                    format!(
                        "damaged or tampered asset cache at {}: {msg}; inspect or remove this directory and retry",
                        bundle.display()
                    )
                })?;
                return Ok(Some(canon));
            }
        }
    }
    Ok(None)
}

pub fn inspect_with_env(env: &AssetEnv) -> AssetInspection {
    match inspect_installed(env) {
        Ok(Some((source, path))) => AssetInspection {
            ok: true,
            source,
            path: Some(path),
            detail: None,
        },
        Err(err) => AssetInspection {
            ok: false,
            source: AssetSource::Invalid,
            path: None,
            detail: Some(err),
        },
        Ok(None) => match inspect_cache(env) {
            Ok(Some(path)) => AssetInspection {
                ok: true,
                source: AssetSource::Cached,
                path: Some(path),
                detail: None,
            },
            Ok(None) => AssetInspection {
                ok: true,
                source: AssetSource::Embedded,
                path: None,
                detail: None,
            },
            Err(err) => AssetInspection {
                ok: false,
                source: AssetSource::Invalid,
                path: None,
                detail: Some(err),
            },
        },
    }
}

pub fn inspect() -> AssetInspection {
    match AssetEnv::from_process() {
        Ok(env) => inspect_with_env(&env),
        Err(err) => AssetInspection {
            ok: false,
            source: AssetSource::Invalid,
            path: None,
            detail: Some(err),
        },
    }
}

fn is_cache_fallthrough(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied
            | io::ErrorKind::NotFound
            | io::ErrorKind::ReadOnlyFilesystem
            | io::ErrorKind::NotADirectory
    ) || matches!(err.raw_os_error(), Some(1 | 2 | 13 | 20 | 30))
}

fn is_rename_race(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::AlreadyExists | io::ErrorKind::DirectoryNotEmpty
    ) || matches!(err.raw_os_error(), Some(17 | 39))
}

fn random_hex_16() -> Result<String, String> {
    let mut buf = [0u8; 8];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|e| format!("cannot read /dev/urandom: {e}"))?;
    let mut out = String::with_capacity(16);
    for b in buf {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

fn sync_dir(path: &Path) -> Result<(), String> {
    let dir = File::open(path)
        .map_err(|e| format!("cannot open directory {} for sync: {e}", path.display()))?;
    // Ignore EINVAL/EROFS on virtual filesystems that do not support dir fsync.
    match dir.sync_all() {
        Ok(()) => Ok(()),
        Err(e) if matches!(e.raw_os_error(), Some(22 | 30)) => Ok(()),
        Err(e) => Err(format!("cannot sync directory {}: {e}", path.display())),
    }
}

fn create_missing_dir_chain(
    target: &Path,
    mode: u32,
    explicit_chmod: bool,
) -> Result<(), io::Error> {
    let mut missing = Vec::new();
    let mut cur = Some(target);
    while let Some(p) = cur {
        match fs::symlink_metadata(p) {
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                missing.push(p.to_path_buf());
                cur = p.parent();
            }
            Err(e) => return Err(e),
        }
    }
    for dir in missing.into_iter().rev() {
        match DirBuilder::new().mode(mode).create(&dir) {
            Ok(()) => {
                if explicit_chmod {
                    fs::set_permissions(&dir, Permissions::from_mode(mode))?;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn populate_bundle_dir(
    staging: &Path,
    dir_mode: u32,
    file_mode: u32,
    explicit_chmod: bool,
) -> Result<(), String> {
    let mut created_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for entry in ASSETS {
        let dest = staging.join(entry.rel_path);
        if let Some(parent) = dest.parent()
            && parent != staging
            && !created_dirs.contains(parent)
        {
            let rel_parent = parent
                .strip_prefix(staging)
                .map_err(|_| "staging parent prefix error".to_string())?;
            let mut acc = staging.to_path_buf();
            for comp in rel_parent.components() {
                acc.push(comp);
                if created_dirs.insert(acc.clone()) {
                    DirBuilder::new()
                        .mode(dir_mode)
                        .create(&acc)
                        .map_err(|e| format!("cannot create asset dir {}: {e}", acc.display()))?;
                    if explicit_chmod {
                        fs::set_permissions(&acc, Permissions::from_mode(dir_mode))
                            .map_err(|e| format!("cannot chmod {}: {e}", acc.display()))?;
                    }
                }
            }
        }
        let slice = &BLOB[entry.offset..entry.offset + entry.len];
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(file_mode)
            .open(&dest)
            .map_err(|e| format!("cannot create asset file {}: {e}", dest.display()))?;
        file.write_all(slice)
            .map_err(|e| format!("cannot write asset file {}: {e}", dest.display()))?;
        file.sync_all()
            .map_err(|e| format!("cannot sync asset file {}: {e}", dest.display()))?;
        drop(file);
        if explicit_chmod {
            fs::set_permissions(&dest, Permissions::from_mode(file_mode))
                .map_err(|e| format!("cannot chmod asset file {}: {e}", dest.display()))?;
        }
    }
    if explicit_chmod {
        fs::set_permissions(staging, Permissions::from_mode(dir_mode))
            .map_err(|e| format!("cannot chmod staging dir {}: {e}", staging.display()))?;
    }
    for dir in created_dirs.iter().rev() {
        sync_dir(dir)?;
    }
    sync_dir(staging)?;
    Ok(())
}

enum DirStep {
    Ready,
    Fallthrough,
    FailClosed(String),
}

fn ensure_private_dir(path: &Path, euid: u32) -> DirStep {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => match fs::symlink_metadata(path) {
            Ok(meta) => match check_dir_meta(path, &meta, euid, true) {
                Ok(()) => DirStep::Ready,
                Err(msg) => DirStep::FailClosed(msg),
            },
            Err(e) => DirStep::FailClosed(format!("cannot stat {}: {e}", path.display())),
        },
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => match fs::symlink_metadata(path) {
            Ok(meta) => match check_dir_meta(path, &meta, euid, true) {
                Ok(()) => DirStep::Ready,
                Err(msg) => DirStep::FailClosed(msg),
            },
            Err(err) => DirStep::FailClosed(format!("cannot stat {}: {err}", path.display())),
        },
        Err(e) if is_cache_fallthrough(&e) => DirStep::Fallthrough,
        Err(e) => DirStep::FailClosed(format!("cannot create {}: {e}", path.display())),
    }
}

fn try_persistent_cache(base: &CacheBase, euid: u32) -> Result<Option<PathBuf>, String> {
    match base {
        CacheBase::XdgCache(dir) => {
            if let Err(e) = create_missing_dir_chain(dir, 0o700, false) {
                if is_cache_fallthrough(&e) {
                    return Ok(None);
                }
                return Err(format!("cannot create cache dir {}: {e}", dir.display()));
            }
        }
        CacheBase::HomeCache { home, cache } => {
            match fs::metadata(home) {
                Ok(m) if m.is_dir() => {}
                Ok(_) => return Ok(None),
                Err(e) if is_cache_fallthrough(&e) => return Ok(None),
                Err(e) => return Err(format!("cannot stat HOME {}: {e}", home.display())),
            }
            match DirBuilder::new().mode(0o700).create(cache) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) if is_cache_fallthrough(&e) => return Ok(None),
                Err(e) => return Err(format!("cannot create {}: {e}", cache.display())),
            }
        }
        CacheBase::Runtime(dir) => match fs::metadata(dir) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Ok(None),
            Err(e) if is_cache_fallthrough(&e) => return Ok(None),
            Err(e) => return Err(format!("cannot stat runtime dir {}: {e}", dir.display())),
        },
    }

    let app_dir = base.base_dir().join("rattle-anything");
    match ensure_private_dir(&app_dir, euid) {
        DirStep::Ready => {}
        DirStep::Fallthrough => return Ok(None),
        DirStep::FailClosed(msg) => return Err(msg),
    }

    let assets_dir = app_dir.join("assets");
    match ensure_private_dir(&assets_dir, euid) {
        DirStep::Ready => {}
        DirStep::Fallthrough => return Ok(None),
        DirStep::FailClosed(msg) => return Err(msg),
    }

    let final_dir = assets_dir.join(BUNDLE_ID);
    if fs::symlink_metadata(&final_dir).is_ok() {
        return verify_bundle_dir(&final_dir, true).map(Some).map_err(|msg| {
            format!(
                "damaged or tampered asset cache at {}: {msg}; inspect or remove this directory and retry",
                final_dir.display()
            )
        });
    }

    let staging = assets_dir.join(format!(".staging-{}-{}", process::id(), random_hex_16()?));
    match DirBuilder::new().mode(0o700).create(&staging) {
        Ok(()) => {}
        Err(e) if is_cache_fallthrough(&e) => return Ok(None),
        Err(e) => {
            return Err(format!(
                "cannot create cache staging dir {}: {e}",
                staging.display()
            ));
        }
    }

    let staged = (|| -> Result<(), String> {
        populate_bundle_dir(&staging, 0o700, 0o600, false)?;
        verify_bundle_dir(&staging, true)?;
        Ok(())
    })();
    if let Err(err) = staged {
        let _ = fs::remove_dir_all(&staging);
        return Err(err);
    }

    match fs::rename(&staging, &final_dir) {
        Ok(()) => {
            sync_dir(&assets_dir)?;
            verify_bundle_dir(&final_dir, true).map(Some)
        }
        Err(e) if is_rename_race(&e) => {
            let _ = fs::remove_dir_all(&staging);
            verify_bundle_dir(&final_dir, true).map(Some).map_err(|msg| {
                format!(
                    "damaged or tampered asset cache at {}: {msg}; inspect or remove this directory and retry",
                    final_dir.display()
                )
            })
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            Err(format!(
                "cannot publish cached assets at {}: {e}",
                final_dir.display()
            ))
        }
    }
}

fn materialize_ephemeral(temp_dir: &Path) -> Result<ResolvedAssets, String> {
    let mut guard_dir = None;
    for _ in 0..8 {
        let candidate = temp_dir.join(format!(
            "rattle-anything-{}-{}",
            process::id(),
            random_hex_16()?
        ));
        match DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => {
                guard_dir = Some(candidate);
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "cannot create ephemeral asset directory under {}: {e}",
                    temp_dir.display()
                ));
            }
        }
    }
    let guard =
        guard_dir.ok_or_else(|| "cannot allocate unique ephemeral directory".to_string())?;
    let bundle = guard.join(BUNDLE_ID);
    let result = (|| -> Result<PathBuf, String> {
        DirBuilder::new().mode(0o700).create(&bundle).map_err(|e| {
            format!(
                "cannot create ephemeral bundle dir {}: {e}",
                bundle.display()
            )
        })?;
        populate_bundle_dir(&bundle, 0o700, 0o600, false)?;
        verify_bundle_dir(&bundle, true)
    })();
    match result {
        Ok(canonical_bundle) => {
            let canonical_guard = canonical_bundle
                .parent()
                .ok_or_else(|| "ephemeral bundle has no parent".to_string())?
                .to_path_buf();
            Ok(ResolvedAssets::Ephemeral {
                guard_dir: canonical_guard,
                bundle_dir: canonical_bundle,
            })
        }
        Err(err) => {
            let _ = fs::remove_dir_all(&guard);
            Err(err)
        }
    }
}

pub fn resolve_for_exec_with_env(env: &AssetEnv) -> Result<ResolvedAssets, String> {
    if let Some((_, path)) = inspect_installed(env)? {
        return Ok(ResolvedAssets::Persistent(path));
    }
    let euid = current_euid()?;
    for base in cache_bases(env) {
        if let Some(path) = try_persistent_cache(&base, euid)? {
            return Ok(ResolvedAssets::Persistent(path));
        }
    }
    materialize_ephemeral(&env.temp_dir)
}

pub fn resolve_for_exec() -> Result<ResolvedAssets, String> {
    let env = AssetEnv::from_process()?;
    resolve_for_exec_with_env(&env)
}

pub fn python_command(resolved: &ResolvedAssets, script_rel: &str) -> Command {
    let mut cmd = Command::new("python3");
    cmd.args(["-I", "-S", "-B"])
        .env("RATTLE_ANYTHING_BUNDLE_DIGEST", BUNDLE_DIGEST);
    match resolved {
        ResolvedAssets::Persistent(bundle_dir) => {
            cmd.arg(bundle_dir.join(script_rel));
        }
        ResolvedAssets::Ephemeral {
            guard_dir,
            bundle_dir,
        } => {
            cmd.arg("-c")
                .arg(EPHEMERAL_BOOT)
                .arg(guard_dir)
                .arg(bundle_dir.join(script_rel));
        }
    }
    cmd
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallStatus {
    Installed(PathBuf),
    AlreadyInstalled(PathBuf),
}

pub fn install_assets(dir: &Path) -> Result<InstallStatus, String> {
    if !dir.is_absolute() {
        return Err(format!(
            "assets install DIR must be an absolute path: {}",
            dir.display()
        ));
    }
    let euid = current_euid()?;
    let root_uid = root_dir_uid()?;

    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            check_dir_meta(dir, &meta, euid, false)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            create_missing_dir_chain(dir, 0o755, true)
                .map_err(|err| format!("cannot create {}: {err}", dir.display()))?;
            let meta = fs::symlink_metadata(dir)
                .map_err(|err| format!("cannot stat {}: {err}", dir.display()))?;
            check_dir_meta(dir, &meta, euid, false)?;
        }
        Err(e) => return Err(format!("cannot stat {}: {e}", dir.display())),
    }

    let canon_dir =
        fs::canonicalize(dir).map_err(|e| format!("cannot canonicalize {}: {e}", dir.display()))?;
    if let Some(parent) = canon_dir.parent() {
        check_canonical_ancestors(parent, euid, root_uid)?;
    }

    let final_dir = canon_dir.join(BUNDLE_ID);
    if fs::symlink_metadata(&final_dir).is_ok() {
        let verified = verify_bundle_dir(&final_dir, false).map_err(|msg| {
            format!(
                "existing asset bundle at {} failed verification: {msg}; inspect or remove it before reinstalling",
                final_dir.display()
            )
        })?;
        return Ok(InstallStatus::AlreadyInstalled(verified));
    }

    let staging = canon_dir.join(format!(".staging-{}-{}", process::id(), random_hex_16()?));
    DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .map_err(|e| format!("cannot create staging directory {}: {e}", staging.display()))?;

    let staged = (|| -> Result<(), String> {
        populate_bundle_dir(&staging, 0o755, 0o644, true)?;
        verify_bundle_dir(&staging, false)?;
        Ok(())
    })();
    if let Err(err) = staged {
        let _ = fs::remove_dir_all(&staging);
        return Err(err);
    }

    match fs::rename(&staging, &final_dir) {
        Ok(()) => {
            sync_dir(&canon_dir)?;
            let verified = verify_bundle_dir(&final_dir, false)?;
            Ok(InstallStatus::Installed(verified))
        }
        Err(e) if is_rename_race(&e) => {
            let _ = fs::remove_dir_all(&staging);
            let verified = verify_bundle_dir(&final_dir, false).map_err(|msg| {
                format!(
                    "existing asset bundle at {} failed verification: {msg}",
                    final_dir.display()
                )
            })?;
            Ok(InstallStatus::AlreadyInstalled(verified))
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            Err(format!(
                "cannot install asset bundle at {}: {e}",
                final_dir.display()
            ))
        }
    }
}

pub fn run_cli(args: &[String]) -> Result<(), String> {
    let sub = args
        .get(1)
        .map(String::as_str)
        .ok_or("usage: rattle-anything assets install DIR [--json] | verify [DIR] [--json]")?;
    let mut json = false;
    let mut dir: Option<PathBuf> = None;
    for arg in &args[2..] {
        match arg.as_str() {
            "--json" if !json => json = true,
            flag if flag.starts_with("--") => {
                return Err(format!("unexpected or duplicate option: {flag}"));
            }
            path if dir.is_none() => dir = Some(PathBuf::from(path)),
            extra => return Err(format!("unexpected argument: {extra}")),
        }
    }

    match sub {
        "install" => {
            let target = dir.ok_or("usage: rattle-anything assets install DIR [--json]")?;
            let outcome = install_assets(&target)?;
            let (status, path) = match outcome {
                InstallStatus::Installed(p) => ("installed", p),
                InstallStatus::AlreadyInstalled(p) => ("already_installed", p),
            };
            if json {
                let payload = serde_json::json!({
                    "schema": ASSETS_SCHEMA,
                    "action": "install",
                    "status": status,
                    "bundle_id": BUNDLE_ID,
                    "bundle_digest": BUNDLE_DIGEST,
                    "cli_source_digest": CLI_SOURCE_DIGEST,
                    "path": path.to_string_lossy(),
                    "files": ASSETS.len(),
                });
                println!("{payload}");
            } else {
                println!(
                    "{status}: {} ({} files) -> {}",
                    BUNDLE_ID,
                    ASSETS.len(),
                    path.display()
                );
            }
            Ok(())
        }
        "verify" => {
            if let Some(target) = dir {
                if !target.is_absolute() {
                    return Err(format!(
                        "assets verify DIR must be an absolute path: {}",
                        target.display()
                    ));
                }
                let bundle = target.join(BUNDLE_ID);
                let verified = verify_bundle_dir(&bundle, false)?;
                if json {
                    let payload = serde_json::json!({
                        "schema": ASSETS_SCHEMA,
                        "action": "verify",
                        "status": "ok",
                        "source": "installed",
                        "bundle_id": BUNDLE_ID,
                        "bundle_digest": BUNDLE_DIGEST,
                        "cli_source_digest": CLI_SOURCE_DIGEST,
                        "path": verified.to_string_lossy(),
                        "files": ASSETS.len(),
                    });
                    println!("{payload}");
                } else {
                    println!(
                        "ok: {} ({} files) at {}",
                        BUNDLE_ID,
                        ASSETS.len(),
                        verified.display()
                    );
                }
                return Ok(());
            }

            let info = inspect();
            if json {
                let mut map = serde_json::Map::new();
                map.insert("schema".into(), ASSETS_SCHEMA.into());
                map.insert("action".into(), "verify".into());
                map.insert("status".into(), if info.ok { "ok" } else { "fail" }.into());
                map.insert("source".into(), info.source.as_str().into());
                map.insert("bundle_id".into(), BUNDLE_ID.into());
                map.insert("bundle_digest".into(), BUNDLE_DIGEST.into());
                map.insert("cli_source_digest".into(), CLI_SOURCE_DIGEST.into());
                map.insert("files".into(), ASSETS.len().into());
                if let Some(path) = &info.path {
                    map.insert("path".into(), path.to_string_lossy().into_owned().into());
                }
                if let Some(detail) = &info.detail {
                    map.insert("error".into(), detail.clone().into());
                }
                println!("{}", serde_json::Value::Object(map));
            } else if info.ok {
                match &info.path {
                    Some(path) => println!(
                        "ok: {} ({}) at {}",
                        BUNDLE_ID,
                        info.source.as_str(),
                        path.display()
                    ),
                    None => println!("ok: {} ({})", BUNDLE_ID, info.source.as_str()),
                }
            } else {
                eprintln!(
                    "invalid assets ({}): {}",
                    BUNDLE_ID,
                    info.detail.as_deref().unwrap_or("verification failed")
                );
            }
            if info.ok {
                Ok(())
            } else {
                Err(info
                    .detail
                    .unwrap_or_else(|| "asset verification failed".into()))
            }
        }
        other => Err(format!(
            "unknown assets subcommand '{other}'; expected 'install' or 'verify'"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let dir = env::temp_dir().join(format!(
                "rattle-assets-test-{label}-{}-{}",
                process::id(),
                random_hex_16().unwrap()
            ));
            DirBuilder::new().mode(0o700).create(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn base_env(tmp: &Path) -> AssetEnv {
        AssetEnv {
            current_exe: tmp.join("prefix/bin/rattle-anything"),
            data_dir: None,
            xdg_data_home: None,
            xdg_cache_home: None,
            xdg_runtime_dir: None,
            home: None,
            temp_dir: tmp.join("tmp"),
        }
    }

    #[test]
    fn embedded_manifest_is_sorted_and_matches_digests() {
        assert_eq!(ASSETS.len(), 68);
        assert!(ASSETS.windows(2).all(|w| w[0].rel_path < w[1].rel_path));
        assert_eq!(ASSETS[0].rel_path, MANIFEST_PATH);
        for entry in ASSETS {
            let bytes = &BLOB[entry.offset..entry.offset + entry.len];
            assert_eq!(sha256_hex(bytes), entry.sha256, "{}", entry.rel_path);
        }
        let iface: serde_json::Value = serde_json::from_str(interfaces_json()).unwrap();
        assert_eq!(iface["assets"], ASSETS_SCHEMA);
    }

    #[test]
    fn install_is_idempotent_and_detects_every_tamper_class() {
        let td = TestDir::new("tamper");
        let share = td.path().join("prefix/share/rattle-anything");
        let first = install_assets(&share).unwrap();
        let bundle = match first {
            InstallStatus::Installed(p) => p,
            other => panic!("expected Installed, got {other:?}"),
        };
        assert_eq!(
            install_assets(&share).unwrap(),
            InstallStatus::AlreadyInstalled(bundle.clone())
        );
        assert_eq!(fs::symlink_metadata(&bundle).unwrap().mode() & 0o777, 0o755);
        assert_eq!(
            fs::symlink_metadata(bundle.join("feasibility/rattle/demo.py"))
                .unwrap()
                .mode()
                & 0o777,
            0o644
        );

        // (a) 1-byte modification
        let demo = bundle.join("feasibility/rattle/demo.py");
        let orig = fs::read(&demo).unwrap();
        let mut modified = orig.clone();
        modified[0] ^= 0x01;
        fs::write(&demo, &modified).unwrap();
        assert!(verify_bundle_dir(&bundle, false).is_err());
        fs::write(&demo, &orig).unwrap();
        assert!(verify_bundle_dir(&bundle, false).is_ok());

        // (b) missing file
        fs::remove_file(&demo).unwrap();
        assert!(verify_bundle_dir(&bundle, false).is_err());
        fs::write(&demo, &orig).unwrap();
        fs::set_permissions(&demo, Permissions::from_mode(0o644)).unwrap();
        assert!(verify_bundle_dir(&bundle, false).is_ok());

        // (c) extra injected file
        let extra = bundle.join("feasibility/rattle/json.py");
        fs::write(&extra, b"raise SystemExit(99)\n").unwrap();
        assert!(verify_bundle_dir(&bundle, false).is_err());
        fs::remove_file(&extra).unwrap();

        // (d) extra directory (__pycache__)
        let pycache = bundle.join("feasibility/rattle/__pycache__");
        fs::create_dir(&pycache).unwrap();
        assert!(verify_bundle_dir(&bundle, false).is_err());
        fs::remove_dir(&pycache).unwrap();

        // (e) symlinked file
        let external = td.path().join("ext_demo.py");
        fs::write(&external, &orig).unwrap();
        fs::remove_file(&demo).unwrap();
        symlink(&external, &demo).unwrap();
        assert!(verify_bundle_dir(&bundle, false).is_err());
        fs::remove_file(&demo).unwrap();

        // (f) hardlinked file (nlink == 2)
        fs::hard_link(&external, &demo).unwrap();
        assert!(verify_bundle_dir(&bundle, false).is_err());
        fs::remove_file(&demo).unwrap();
        fs::write(&demo, &orig).unwrap();
        fs::set_permissions(&demo, Permissions::from_mode(0o644)).unwrap();
        assert!(verify_bundle_dir(&bundle, false).is_ok());

        // (g) group-writable and world-writable file
        fs::set_permissions(&demo, Permissions::from_mode(0o664)).unwrap();
        assert!(verify_bundle_dir(&bundle, false).is_err());
        fs::set_permissions(&demo, Permissions::from_mode(0o666)).unwrap();
        assert!(verify_bundle_dir(&bundle, false).is_err());
        fs::set_permissions(&demo, Permissions::from_mode(0o644)).unwrap();
        assert!(verify_bundle_dir(&bundle, false).is_ok());

        // (h) tampered bundle-manifest.json
        let manifest = bundle.join(MANIFEST_PATH);
        let orig_manifest = fs::read(&manifest).unwrap();
        fs::write(&manifest, b"{}").unwrap();
        assert!(verify_bundle_dir(&bundle, false).is_err());
        fs::write(&manifest, &orig_manifest).unwrap();
        assert!(verify_bundle_dir(&bundle, false).is_ok());
    }

    #[test]
    fn resolution_precedence_and_fail_closed_invariants() {
        let td = TestDir::new("resolve");
        fs::create_dir_all(td.path().join("tmp")).unwrap();
        let mut env = base_env(td.path());

        // Embedded when nothing installed yet.
        let info = inspect_with_env(&env);
        assert!(info.ok && info.source == AssetSource::Embedded);

        // Relative XDG vars are ignored per XDG spec.
        env.xdg_data_home = Some(OsString::from("relative/data"));
        env.xdg_cache_home = Some(OsString::from("relative/cache"));
        let info = inspect_with_env(&env);
        assert!(info.ok && info.source == AssetSource::Embedded);

        // Install into sibling share -> Installed.
        let share = td.path().join("prefix/share/rattle-anything");
        let InstallStatus::Installed(bundle) = install_assets(&share).unwrap() else {
            panic!("expected install");
        };
        let info = inspect_with_env(&env);
        assert!(info.ok && info.source == AssetSource::Installed);

        // Bad RATTLE_ANYTHING_DATA_DIR fails closed (does not fall back to sibling share).
        env.data_dir = Some(td.path().join("missing-data").into_os_string());
        assert!(!inspect_with_env(&env).ok);
        assert!(resolve_for_exec_with_env(&env).is_err());
        env.data_dir = None;

        // Tampered sibling share fails closed (does not fall back to XDG or embedded).
        let xdg_data = td.path().join("xdg-data");
        install_assets(&xdg_data.join("rattle-anything")).unwrap();
        env.xdg_data_home = Some(xdg_data.into_os_string());
        let demo = bundle.join("feasibility/rattle/demo.py");
        let orig = fs::read(&demo).unwrap();
        fs::write(&demo, b"tampered").unwrap();
        let bad = inspect_with_env(&env);
        assert!(!bad.ok && bad.source == AssetSource::Invalid);
        assert!(resolve_for_exec_with_env(&env).is_err());
        fs::write(&demo, &orig).unwrap();

        // Remove sibling share -> falls through to XDG data.
        fs::remove_dir_all(&share).unwrap();
        let xdg_info = inspect_with_env(&env);
        assert!(xdg_info.ok && xdg_info.source == AssetSource::XdgData);

        // Unversioned sibling share fails closed.
        fs::create_dir_all(share.join("feasibility")).unwrap();
        assert!(!inspect_with_env(&env).ok);
        fs::remove_dir_all(&share).unwrap();
    }

    #[test]
    fn cache_creation_fallthrough_and_unsafe_cache_inspection() {
        let td = TestDir::new("cache");
        fs::create_dir_all(td.path().join("tmp")).unwrap();
        let mut env = base_env(td.path());

        // Missing XDG_CACHE_HOME is created cleanly (C3).
        let xdg_cache = td.path().join("new-xdg-cache");
        env.xdg_cache_home = Some(xdg_cache.clone().into_os_string());
        let resolved = resolve_for_exec_with_env(&env).unwrap();
        let ResolvedAssets::Persistent(cached_bundle) = resolved else {
            panic!("expected Persistent cache");
        };
        assert!(cached_bundle.starts_with(fs::canonicalize(&xdg_cache).unwrap()));
        let info = inspect_with_env(&env);
        assert!(info.ok && info.source == AssetSource::Cached);

        // Unsafe existing rattle-anything cache dir makes doctor inspect return Invalid (C6).
        let app_cache = xdg_cache.join("rattle-anything");
        fs::set_permissions(&app_cache, Permissions::from_mode(0o755)).unwrap();
        let bad = inspect_with_env(&env);
        assert!(!bad.ok && bad.source == AssetSource::Invalid);
        assert!(resolve_for_exec_with_env(&env).is_err());
        fs::set_permissions(&app_cache, Permissions::from_mode(0o700)).unwrap();

        // HOME=/dev/null (ENOTDIR) falls through cleanly to ephemeral (E6).
        env.xdg_cache_home = None;
        env.home = Some(OsString::from("/dev/null"));
        let ephem = resolve_for_exec_with_env(&env).unwrap();
        let ResolvedAssets::Ephemeral {
            guard_dir,
            bundle_dir,
        } = ephem
        else {
            panic!("expected Ephemeral fallback for HOME=/dev/null");
        };
        assert!(verify_bundle_dir(&bundle_dir, true).is_ok());
        fs::remove_dir_all(guard_dir).unwrap();

        // Missing $HOME/.cache is created cleanly when $HOME exists (S2).
        let fresh_home = td.path().join("fresh-home");
        fs::create_dir(&fresh_home).unwrap();
        env.home = Some(fresh_home.clone().into_os_string());
        let resolved = resolve_for_exec_with_env(&env).unwrap();
        assert!(matches!(resolved, ResolvedAssets::Persistent(_)));
        assert!(fresh_home.join(".cache/rattle-anything/assets").is_dir());
    }

    #[test]
    fn ancestor_metadata_policy_covers_namespaces_and_foreign_users() {
        // Normal host: euid=1000, root_uid=0.
        assert!(check_ancestor_meta(0, 0o40755, 1000, 0).is_ok());
        assert!(check_ancestor_meta(1000, 0o40755, 1000, 0).is_ok());
        assert!(check_ancestor_meta(0, 0o41777, 1000, 0).is_ok()); // /tmp sticky
        assert!(check_ancestor_meta(1000, 0o42775, 1000, 0).is_ok()); // shared build dir owned by euid
        assert!(check_ancestor_meta(2000, 0o40755, 1000, 0).is_err()); // foreign owner rejected
        assert!(check_ancestor_meta(0, 0o40777, 1000, 0).is_err()); // world-writable non-sticky rejected

        // Unmapped user namespace: euid=1000, root_uid=65534.
        assert!(check_ancestor_meta(65534, 0o40755, 1000, 65534).is_ok());
        assert!(check_ancestor_meta(65534, 0o41777, 1000, 65534).is_ok());
        assert!(check_ancestor_meta(2000, 0o40755, 1000, 65534).is_err());
        assert!(check_ancestor_meta(65534, 0o40777, 1000, 65534).is_err());
    }
}
