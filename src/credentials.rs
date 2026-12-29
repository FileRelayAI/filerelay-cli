#[cfg(windows)]
mod windows_acl;

use crate::Result;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
};

pub struct Store {
    origin: String,
    directory: Option<PathBuf>,
    file_only: bool,
}

impl Store {
    pub fn new(origin: &str) -> Result<Self> {
        let directory = env::var_os("FILERELAY_CREDENTIAL_DIR").map(PathBuf::from);
        if let Some(directory) = &directory
            && !directory.is_absolute()
        {
            return Err("Credential directory must be absolute".into());
        }
        Ok(Self {
            origin: origin.into(),
            file_only: directory.is_some(),
            directory,
        })
    }

    fn directory(&self) -> Result<PathBuf> {
        let directory = match &self.directory {
            Some(directory) => directory.clone(),
            None => PathBuf::from(
                env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
                    .ok_or("Home directory unavailable")?,
            )
            .join(".filerelay")
            .join("credentials"),
        };
        if !directory.is_absolute() {
            return Err("Credential directory must be absolute".into());
        }
        Ok(directory)
    }

    fn path(&self, directory: &Path) -> PathBuf {
        directory.join(format!(
            "{}.key",
            URL_SAFE_NO_PAD.encode(Sha256::digest(self.origin.as_bytes()))
        ))
    }

    fn entry(&self) -> Result<keyring::Entry> {
        keyring::Entry::new("FileRelay CLI", &self.origin)
            .map_err(|_| "OS credential store unavailable".into())
    }

    pub fn save(&self, secret: &str) -> Result<()> {
        if !self.file_only {
            if let Ok(entry) = self.entry()
                && entry.set_password(secret).is_ok()
            {
                self.remove_file()?;
                return Ok(());
            }
            eprintln!(
                "OS credential store unavailable; saving credential in a private local file."
            );
        }
        let directory = self.directory()?;
        private_directory(&directory)?;
        let temporary = directory.join(format!("{}.tmp", crate::random_text()?));
        let result = (|| {
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            #[cfg(windows)]
            windows_acl::creation_options(&mut options);
            let mut file = options
                .open(&temporary)
                .map_err(|_| "Could not create private credential file")?;
            #[cfg(windows)]
            windows_acl::file_acl(&file, true)?;
            file.write_all(secret.as_bytes())
                .map_err(|_| "Could not save credential")?;
            file.sync_all().map_err(|_| "Could not save credential")?;
            // Windows rename does not replace an existing file.
            #[cfg(windows)]
            self.remove_file()?;
            fs::rename(&temporary, self.path(&directory))
                .map_err(|_| "Could not save credential")?;
            Ok(())
        })();
        let _ = fs::remove_file(temporary);
        result
    }

    pub fn load(&self) -> Result<String> {
        if let Ok(directory) = self.directory() {
            let path = self.path(&directory);
            match fs::symlink_metadata(&path) {
                Ok(metadata) => {
                    private_directory(&directory)?;
                    if !metadata.is_file() || metadata.file_type().is_symlink() {
                        return Err("Unsafe credential file".into());
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        if metadata.permissions().mode() & 0o777 != 0o600 {
                            return Err("Credential file must have mode 0600".into());
                        }
                    }
                    #[cfg(windows)]
                    windows_acl::path(&path, false)?;
                    return fs::read_to_string(path)
                        .map_err(|_| "Could not read credential".into());
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(_) => return Err("Could not read credential".into()),
            }
        }
        if self.file_only {
            return Err("Not logged in for this server. Run filerelay login.".into());
        }
        self.entry()?.get_password().map_err(|_| {
            "Not logged in or OS credential store unavailable. Run filerelay login.".into()
        })
    }

    /// Whether there was a credential file to remove.
    fn remove_file(&self) -> Result<bool> {
        let Ok(directory) = self.directory() else {
            return Ok(false);
        };
        let path = self.path(&directory);
        // Without a credential file, the state of its directory does not matter.
        if fs::symlink_metadata(&path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return Ok(false);
        }
        private_directory(&directory)?;
        fs::remove_file(path).map_err(|_| "Could not remove local credential file")?;
        Ok(true)
    }

    pub fn delete(&self) -> Result<()> {
        let removed = self.remove_file()?;
        if self.file_only {
            return Ok(());
        }
        let failure = match self.entry().map(|entry| entry.delete_credential()) {
            Ok(Ok(()) | Err(keyring::Error::NoEntry)) => return Ok(()),
            Ok(Err(_)) => "Could not remove OS credential. Revoke the key in Settings.",
            Err(_) => {
                "OS credential store unavailable; could not confirm logout. Revoke the key in Settings."
            }
        };
        // Login writes the file only when the OS store is unavailable, so the
        // file held the current login.
        if removed {
            eprintln!(
                "Removed the local credential file. The OS credential store is unavailable, so an older login saved there was not checked."
            );
            return Ok(());
        }
        Err(failure.into())
    }
}

// Webhook secrets are returned once. Reserve a protected destination before
// registering the endpoint; never overwrite an existing file.
pub fn create_secret_file(path: &Path) -> Result<fs::File> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = parent
        .canonicalize()
        .map_err(|_| "Secret file directory must exist")?;
    // Check the supplied path too, before canonicalization can hide symlinks.
    for ancestor in path.ancestors() {
        if fs::symlink_metadata(ancestor).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err("Secret file path cannot use symlinks".into());
        }
    }
    private_directory(&parent)?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(windows)]
    windows_acl::creation_options(&mut options);
    let file = options
        .open(path)
        .map_err(|_| "Could not create new secret file")?;
    #[cfg(windows)]
    windows_acl::file_acl(&file, true)?;
    Ok(file)
}

fn private_directory(path: &Path) -> Result<()> {
    // Reject redirected storage before creating directories or reading secrets.
    for ancestor in path.ancestors() {
        if let Ok(metadata) = fs::symlink_metadata(ancestor)
            && metadata.file_type().is_symlink()
        {
            return Err("Credential directory cannot use symlinks".into());
        }
    }
    #[cfg(windows)]
    let newly_created = {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|_| "Could not create private credential directory")?;
        }
        match fs::create_dir(path) {
            Ok(()) => true,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(_) => return Err("Could not create private credential directory".into()),
        }
    };
    #[cfg(not(windows))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(not(windows))]
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    #[cfg(not(windows))]
    builder
        .create(path)
        .map_err(|_| "Could not create private credential directory")?;
    let metadata =
        fs::symlink_metadata(path).map_err(|_| "Could not inspect credential directory")?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err("Unsafe credential directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o777 != 0o700 {
            return Err("Credential directory must have mode 0700".into());
        }
    }
    #[cfg(windows)]
    {
        if newly_created
            && fs::read_dir(path)
                .map_err(|_| "Could not inspect credential directory")?
                .next()
                .is_some()
        {
            return Err("New credential directory must be empty".into());
        }
        windows_acl::path(path, newly_created)?;
    }
    Ok(())
}
