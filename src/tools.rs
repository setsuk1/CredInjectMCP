//! Lookup of external helper programs (sops, age-keygen, curl, editors).
//!
//! A helper installed next to the running `credinject` executable wins; otherwise
//! the bare program name is returned and the operating system searches PATH.
use std::{
    env,
    ffi::OsString,
    path::{Path, PathBuf},
};

/// Program to start for `name`: `<exe dir>/<name>[.exe]` when it exists there,
/// otherwise the bare name for a PATH lookup.
pub fn program(name: &str) -> PathBuf {
    let exe_dir = env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    program_in(name, exe_dir.as_deref())
}

/// Same lookup with an explicit folder.
pub fn program_in(name: &str, exe_dir: Option<&Path>) -> PathBuf {
    if let Some(dir) = exe_dir {
        for file_name in file_names(name) {
            let candidate = dir.join(file_name);
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    PathBuf::from(name)
}

fn file_names(name: &str) -> Vec<String> {
    if cfg!(windows) {
        vec![format!("{name}.exe")]
    } else {
        vec![name.to_owned()]
    }
}

/// True when `name` resolves on PATH (Windows also tries `.cmd` and `.bat`).
pub fn on_path(name: &str) -> bool {
    let Some(paths) = env::var_os("PATH") else {
        return false;
    };
    let suffixes: &[&str] = if cfg!(windows) {
        &["", ".exe", ".cmd", ".bat"]
    } else {
        &[""]
    };
    env::split_paths(&paths).any(|dir| {
        suffixes
            .iter()
            .any(|suffix| dir.join(format!("{name}{suffix}")).is_file())
    })
}

/// Editor command for `credinject edit`, in priority order: the `--editor`
/// value, `code --wait` when `code` is on PATH, then the OS default.
pub fn select_editor(flag: Option<&str>, code_on_path: bool) -> String {
    if let Some(editor) = flag.map(str::trim).filter(|value| !value.is_empty()) {
        return editor.to_owned();
    }
    if code_on_path {
        return "code --wait".to_owned();
    }
    default_editor(|name| env::var_os(name))
}

fn default_editor(var: impl Fn(&str) -> Option<OsString>) -> String {
    if cfg!(windows) {
        return "notepad".to_owned();
    }
    ["VISUAL", "EDITOR"]
        .into_iter()
        .find_map(|name| var(name).and_then(|value| value.into_string().ok()))
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "vi".to_owned())
}

