use std::{
    cmp::Ordering,
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex, MutexGuard},
    time::SystemTime,
};

use anyhow::anyhow;
use tracing::warn;
use uuid::Uuid;

use crate::model::params::{DEFAULT_PROFILE_UUID, TunnelParams};

static STORE: LazyLock<ConnectionProfilesStore> = LazyLock::new(ConnectionProfilesStore::new);

fn order_file(dir: &Path) -> PathBuf {
    dir.join("profiles.order")
}

fn sort_by_saved_order(profiles: &mut [TunnelParams], order_file: &Path) {
    let order: Vec<Uuid> = fs::read_to_string(order_file)
        .ok()
        .map(|s| s.lines().filter_map(|l| l.trim().parse().ok()).collect())
        .unwrap_or_default();

    profiles.sort_by(|a, b| {
        let ai = order.iter().position(|id| *id == a.profile_id);
        let bi = order.iter().position(|id| *id == b.profile_id);
        match (ai, bi) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            // unknown to the order file: default goes first, rest alphabetical
            (None, None) => {
                if a.profile_id == DEFAULT_PROFILE_UUID {
                    Ordering::Less
                } else if b.profile_id == DEFAULT_PROFILE_UUID {
                    Ordering::Greater
                } else {
                    a.profile_name.cmp(&b.profile_name)
                }
            }
        }
    });
}

fn modified_time(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
}

struct ProfilesState {
    profiles: Vec<Arc<TunnelParams>>,
    connected: Uuid,
    modified: HashMap<PathBuf, SystemTime>,
}

impl ProfilesState {
    fn new(profiles: Vec<TunnelParams>) -> Self {
        let modified = profiles
            .iter()
            .filter_map(|p| Some((p.config_file.clone(), modified_time(&p.config_file)?)))
            .collect();
        Self {
            profiles: profiles.into_iter().map(Arc::new).collect(),
            connected: DEFAULT_PROFILE_UUID,
            modified,
        }
    }

    // Another process, such as snxctl saving the credentials, may have rewritten a profile file.
    fn refresh(&mut self) {
        for item in &mut self.profiles {
            let Some(mtime) = modified_time(&item.config_file) else {
                continue;
            };
            if self.modified.get(&item.config_file) == Some(&mtime) {
                continue;
            }
            self.modified.insert(item.config_file.clone(), mtime);
            match TunnelParams::load(&item.config_file) {
                Ok(params) if params.profile_id == item.profile_id => *item = Arc::new(params),
                Ok(_) => {}
                Err(e) => warn!("Cannot reload {}: {e}", item.config_file.display()),
            }
        }
    }

    fn find(&self, uuid: Uuid) -> Option<Arc<TunnelParams>> {
        self.profiles.iter().find(|p| p.profile_id == uuid).cloned()
    }

    fn order(&self) -> Vec<Uuid> {
        self.profiles.iter().map(|p| p.profile_id).collect()
    }
}

pub struct ConnectionProfilesStore {
    state: Mutex<ProfilesState>,
    path: PathBuf,
}

impl ConnectionProfilesStore {
    fn new() -> Self {
        Self::new_in(TunnelParams::default_config_dir())
    }

    pub fn new_in<P: AsRef<Path>>(path: P) -> Self {
        let path = path.as_ref().to_owned();
        let mut all = TunnelParams::load_all_from(&path);
        if all.is_empty() {
            all.push(TunnelParams {
                config_file: path.join("snx-rs.conf"),
                ..Default::default()
            });
        }
        sort_by_saved_order(&mut all, &order_file(&path));

        Self {
            state: Mutex::new(ProfilesState::new(all)),
            path,
        }
    }

    pub fn instance() -> &'static Self {
        &STORE
    }

    fn lock(&self) -> MutexGuard<'_, ProfilesState> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.refresh();
        state
    }

    pub fn all(&self) -> Vec<Arc<TunnelParams>> {
        self.lock().profiles.clone()
    }

    pub fn reorder(&self, from: usize, to: usize) {
        let order = {
            let mut state = self.lock();
            if from >= state.profiles.len() || to >= state.profiles.len() || from == to {
                return;
            }
            let item = state.profiles.remove(from);
            state.profiles.insert(to, item);
            state.order()
        };
        let _ = self.save_profile_order(&order);
    }

    pub fn get(&self, uuid: Uuid) -> Option<Arc<TunnelParams>> {
        self.lock().find(uuid)
    }

    /// Look up a profile by its UUID (string form) or by display name.
    pub fn find_by_name_or_uuid(&self, name_or_uuid: &str) -> Option<Arc<TunnelParams>> {
        let by_uuid = name_or_uuid.parse::<Uuid>().ok();
        self.lock()
            .profiles
            .iter()
            .find(|p| Some(p.profile_id) == by_uuid || p.profile_name == name_or_uuid)
            .cloned()
    }

    pub fn get_connected(&self) -> Arc<TunnelParams> {
        let state = self.lock();
        state
            .find(state.connected)
            .or_else(|| state.find(DEFAULT_PROFILE_UUID))
            .unwrap_or_else(|| Arc::new(TunnelParams::default()))
    }

    pub fn get_default(&self) -> Arc<TunnelParams> {
        self.get(DEFAULT_PROFILE_UUID)
            .unwrap_or_else(|| Arc::new(TunnelParams::default()))
    }

    pub fn set_connected(&self, uuid: Uuid) {
        self.lock().connected = uuid;
    }

    pub fn save(&self, params: Arc<TunnelParams>) {
        let _ = params.save();
        let order = {
            let mut state = self.lock();
            let mut added = false;
            if let Some(item) = state.profiles.iter_mut().find(|p| p.profile_id == params.profile_id) {
                *item = params.clone();
            } else {
                state.profiles.push(params.clone());
                added = true;
            }
            added.then(|| state.order())
        };
        if let Some(order) = order {
            let _ = self.save_profile_order(&order);
        }
    }

    /// Applies `update` to the profile as it is on disk, so that changes made outside this process are kept.
    pub fn update<F>(&self, uuid: Uuid, update: F) -> anyhow::Result<()>
    where
        F: FnOnce(&mut TunnelParams),
    {
        let config_file = self
            .get(uuid)
            .map(|p| p.config_file.clone())
            .ok_or_else(|| anyhow!("Profile {uuid} not found"))?;

        let mut params = TunnelParams::load(&config_file)?;
        update(&mut params);
        params.save()?;

        let params = Arc::new(params);
        if let Some(item) = self.lock().profiles.iter_mut().find(|p| p.profile_id == uuid) {
            *item = params;
        }
        Ok(())
    }

    pub fn remove(&self, uuid: Uuid) {
        let (file, order) = {
            let mut state = self.lock();
            let file = state
                .profiles
                .iter()
                .find(|p| p.profile_id == uuid)
                .map(|p| p.config_file.clone());
            state.profiles.retain(|p| p.profile_id != uuid);
            (file, state.order())
        };
        if let Some(path) = file {
            let _ = std::fs::remove_file(path);
        }
        let _ = self.save_profile_order(&order);
    }

    fn save_profile_order(&self, order: &[Uuid]) -> anyhow::Result<()> {
        fs::create_dir_all(&self.path)?;
        let body: String = order.iter().map(|u| format!("{u}\n")).collect();
        fs::write(order_file(&self.path), body)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use tempfile::TempDir;

    use super::*;

    fn write_profile(dir: &Path, name: &str, id: Uuid) -> Arc<TunnelParams> {
        let params = TunnelParams {
            profile_name: name.to_owned(),
            profile_id: id,
            config_file: dir.join(format!("{id}.conf")),
            ..Default::default()
        };
        params.save().unwrap();
        Arc::new(params)
    }

    #[test]
    fn new_in_empty_dir_creates_default_profile() {
        let dir = TempDir::new().unwrap();
        let store = ConnectionProfilesStore::new_in(dir.path());

        let all = store.all();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].profile_id, DEFAULT_PROFILE_UUID);
        assert_eq!(all[0].config_file, dir.path().join("snx-rs.conf"));
    }

    #[test]
    fn new_in_loads_existing_profiles() {
        let dir = TempDir::new().unwrap();
        let id1 = Uuid::new_v4();
        let id2 = Uuid::new_v4();
        write_profile(dir.path(), "alpha", id1);
        write_profile(dir.path(), "beta", id2);

        let store = ConnectionProfilesStore::new_in(dir.path());
        let all = store.all();
        assert_eq!(all.len(), 2);
        assert!(all.iter().any(|p| p.profile_id == id1));
        assert!(all.iter().any(|p| p.profile_id == id2));
    }

    #[test]
    fn update_keeps_changes_made_on_disk() {
        let dir = TempDir::new().unwrap();
        let id = Uuid::new_v4();
        let profile = write_profile(dir.path(), "alpha", id);

        let store = ConnectionProfilesStore::new_in(dir.path());

        TunnelParams {
            server_name: "edited.example.com".to_owned(),
            ..(*profile).clone()
        }
        .save()
        .unwrap();

        store.update(id, |p| p.user_name = "user".to_owned()).unwrap();

        let on_disk = TunnelParams::load(&profile.config_file).unwrap();
        assert_eq!(on_disk.user_name, "user");
        assert_eq!(on_disk.server_name, "edited.example.com");
        assert_eq!(store.get(id).unwrap().user_name, "user");
    }

    #[test]
    fn picks_up_profile_changed_on_disk() {
        let dir = TempDir::new().unwrap();
        let id = Uuid::new_v4();
        let profile = write_profile(dir.path(), "alpha", id);

        let store = ConnectionProfilesStore::new_in(dir.path());
        assert_eq!(store.get(id).unwrap().user_name, "");

        TunnelParams {
            user_name: "user".to_owned(),
            ..(*profile).clone()
        }
        .save()
        .unwrap();
        // make the change visible even where the file system's timestamps are coarse
        fs::File::options()
            .write(true)
            .open(&profile.config_file)
            .unwrap()
            .set_modified(SystemTime::now() + std::time::Duration::from_secs(10))
            .unwrap();

        assert_eq!(store.get(id).unwrap().user_name, "user");
        assert_eq!(store.all()[0].user_name, "user");
    }

    #[test]
    fn update_reports_unknown_profile() {
        let dir = TempDir::new().unwrap();
        let store = ConnectionProfilesStore::new_in(dir.path());
        assert!(store.update(Uuid::new_v4(), |_| {}).is_err());
    }

    #[test]
    fn get_returns_profile_by_uuid() {
        let dir = TempDir::new().unwrap();
        let id = Uuid::new_v4();
        write_profile(dir.path(), "alpha", id);

        let store = ConnectionProfilesStore::new_in(dir.path());
        assert_eq!(store.get(id).unwrap().profile_id, id);
        assert!(store.get(Uuid::new_v4()).is_none());
    }

    #[test]
    fn find_by_name_or_uuid_matches_either() {
        let dir = TempDir::new().unwrap();
        let id = Uuid::new_v4();
        write_profile(dir.path(), "alpha", id);

        let store = ConnectionProfilesStore::new_in(dir.path());
        assert_eq!(store.find_by_name_or_uuid("alpha").unwrap().profile_id, id);
        assert_eq!(store.find_by_name_or_uuid(&id.to_string()).unwrap().profile_id, id);
        assert!(store.find_by_name_or_uuid("missing").is_none());
    }

    #[test]
    fn get_default_returns_default_profile() {
        let dir = TempDir::new().unwrap();
        let store = ConnectionProfilesStore::new_in(dir.path());
        assert_eq!(store.get_default().profile_id, DEFAULT_PROFILE_UUID);
    }

    #[test]
    fn set_connected_changes_get_connected() {
        let dir = TempDir::new().unwrap();
        let id = Uuid::new_v4();
        write_profile(dir.path(), "alpha", id);

        let store = ConnectionProfilesStore::new_in(dir.path());
        assert_eq!(store.get_connected().profile_id, DEFAULT_PROFILE_UUID);

        store.set_connected(id);
        assert_eq!(store.get_connected().profile_id, id);

        store.set_connected(Uuid::new_v4());
        assert_eq!(store.get_connected().profile_id, DEFAULT_PROFILE_UUID);
    }

    #[test]
    fn save_adds_and_updates_profile() {
        let dir = TempDir::new().unwrap();
        let store = ConnectionProfilesStore::new_in(dir.path());

        let id = Uuid::new_v4();
        let params = Arc::new(TunnelParams {
            profile_name: "alpha".to_owned(),
            profile_id: id,
            config_file: dir.path().join(format!("{id}.conf")),
            ..Default::default()
        });
        store.save(params.clone());
        assert_eq!(store.all().len(), 2);
        assert_eq!(store.get(id).unwrap().profile_name, "alpha");

        let updated = Arc::new(TunnelParams {
            profile_name: "renamed".to_owned(),
            ..(*params).clone()
        });
        store.save(updated);
        assert_eq!(store.all().len(), 2);
        assert_eq!(store.get(id).unwrap().profile_name, "renamed");
    }

    #[test]
    fn remove_drops_profile_and_deletes_file() {
        let dir = TempDir::new().unwrap();
        let id = Uuid::new_v4();
        let params = write_profile(dir.path(), "alpha", id);
        assert!(params.config_file.exists());

        let store = ConnectionProfilesStore::new_in(dir.path());
        store.remove(id);

        assert!(store.get(id).is_none());
        assert!(!params.config_file.exists());
    }

    #[test]
    fn reorder_swaps_profiles_in_memory() {
        let dir = TempDir::new().unwrap();
        let id1 = Uuid::new_v4();
        let id2 = Uuid::new_v4();
        write_profile(dir.path(), "alpha", id1);
        write_profile(dir.path(), "beta", id2);

        let store = ConnectionProfilesStore::new_in(dir.path());
        let before = store.all();
        let first = before[0].profile_id;
        let second = before[1].profile_id;

        store.reorder(0, 1);
        let after = store.all();
        assert_eq!(after[0].profile_id, second);
        assert_eq!(after[1].profile_id, first);

        store.reorder(5, 0);
        store.reorder(0, 0);
        let after = store.all();
        assert_eq!(after[0].profile_id, second);
        assert_eq!(after[1].profile_id, first);
    }

    #[test]
    fn reorder_persists_in_store_dir() {
        let dir = TempDir::new().unwrap();
        write_profile(dir.path(), "alpha", Uuid::new_v4());
        write_profile(dir.path(), "beta", Uuid::new_v4());

        let store = ConnectionProfilesStore::new_in(dir.path());
        store.reorder(0, 1);
        let expected: Vec<Uuid> = store.all().iter().map(|p| p.profile_id).collect();
        assert!(dir.path().join("profiles.order").exists());

        let reloaded = ConnectionProfilesStore::new_in(dir.path());
        let actual: Vec<Uuid> = reloaded.all().iter().map(|p| p.profile_id).collect();
        assert_eq!(actual, expected);
    }
}
