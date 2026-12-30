//! Where to look and where to keep guardia's own data. Everything that touches
//! the machine goes through here, so tests can point it at a temporary folder.

use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Context {
    /// Folder searched for `.env` files. Defaults to the home folder.
    pub search_root: PathBuf,
    pub home: PathBuf,
    /// guardia's own folder: journal and set-aside autostart files.
    pub data_dir: PathBuf,
    /// LaunchAgents of the current user.
    pub user_autostart: PathBuf,
    /// LaunchAgents and LaunchDaemons that apply to every user. Only ever read.
    pub shared_autostart: Vec<PathBuf>,
    /// Folders above this one are assumed to be open to other accounts.
    /// `None` checks them all the way up.
    pub(crate) reach_base: Option<PathBuf>,
}

impl Context {
    pub fn for_current_user() -> io::Result<Context> {
        let home = std::env::home_dir()
            .filter(|h| h.is_absolute())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "home folder not found"))?;
        // A link in the path to the home folder itself is fine: resolve it once,
        // then refuse every link below it.
        Ok(Self::new(std::fs::canonicalize(home)?))
    }

    fn new(home: PathBuf) -> Context {
        Context {
            search_root: home.clone(),
            data_dir: home.join("Library/Application Support/guardia"),
            user_autostart: home.join("Library/LaunchAgents"),
            shared_autostart: vec![
                PathBuf::from("/Library/LaunchAgents"),
                PathBuf::from("/Library/LaunchDaemons"),
            ],
            home,
            reach_base: None,
        }
    }

    /// A context confined to `root`, for tests. Never touches the real
    /// autostart folders.
    #[doc(hidden)]
    pub fn sandboxed(root: &Path) -> Context {
        let root = std::fs::canonicalize(root).expect("test folder exists");
        let mut ctx = Self::new(root.clone());
        ctx.data_dir = root.join("guardia-data");
        ctx.user_autostart = root.join("autostart");
        ctx.shared_autostart = vec![root.join("autostart-shared")];
        ctx.reach_base = Some(root);
        ctx
    }

    pub(crate) fn journal_dir(&self) -> PathBuf {
        self.data_dir.join("journal")
    }

    pub(crate) fn set_aside_dir(&self) -> PathBuf {
        self.data_dir.join("disabled")
    }
}
