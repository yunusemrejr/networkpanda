//! Local, user-owned annotations: friendly device names and muted findings.
//!
//! Stored as a small JSON document under the XDG config directory and written
//! atomically (temp file + rename) so a crash can never leave a half file.

use np_core::model::Device;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

pub const UI_ZOOM_MIN_PCT: u16 = 80;
pub const UI_ZOOM_MAX_PCT: u16 = 150;
pub const UI_ZOOM_STEP_PCT: u16 = 10;

fn default_ui_zoom_pct() -> u16 {
    100
}

fn default_theme() -> String {
    "obsidian".to_owned()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileData {
    #[serde(default)]
    pub device_names: BTreeMap<String, String>,
    #[serde(default)]
    pub muted_findings: BTreeSet<String>,
    #[serde(default = "default_ui_zoom_pct")]
    pub ui_zoom_pct: u16,
    #[serde(default = "default_theme")]
    pub theme: String,
}

impl Default for ProfileData {
    fn default() -> Self {
        Self {
            device_names: BTreeMap::new(),
            muted_findings: BTreeSet::new(),
            ui_zoom_pct: default_ui_zoom_pct(),
            theme: default_theme(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Profile {
    pub data: ProfileData,
    pub path: PathBuf,
    pub dirty: bool,
    pub load_error: Option<String>,
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            data: ProfileData::default(),
            path: default_profile_path(),
            dirty: false,
            load_error: None,
        }
    }
}

pub fn default_profile_path() -> PathBuf {
    if let Some(p) = std::env::var_os("NP_PROFILE") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from(".config"));
    base.join("networkpanda").join("profile.json")
}

impl Profile {
    /// Load the profile from the default path. Missing files are normal; a
    /// malformed file is reported in `load_error` and never overwritten until
    /// the user changes something.
    pub fn load() -> Self {
        Self::load_from(default_profile_path())
    }

    pub fn load_from(path: PathBuf) -> Self {
        let mut profile = Self {
            path,
            ..Default::default()
        };
        match std::fs::read_to_string(&profile.path) {
            Ok(text) => match serde_json::from_str::<ProfileData>(&text) {
                Ok(data) => profile.data = data,
                Err(e) => {
                    profile.load_error = Some(format!(
                        "could not read saved names/mutes ({e}); using an empty profile"
                    ));
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                profile.load_error = Some(format!("could not open saved profile ({e})"));
            }
        }
        profile
    }

    /// Bounded interface zoom percentage persisted with the profile.
    pub fn ui_zoom_pct(&self) -> u16 {
        self.data.ui_zoom_pct.clamp(UI_ZOOM_MIN_PCT, UI_ZOOM_MAX_PCT)
    }

    pub fn ui_zoom_factor(&self) -> f32 {
        self.ui_zoom_pct() as f32 / 100.0
    }

    pub fn set_ui_zoom_pct(&mut self, pct: u16) -> bool {
        let next = pct.clamp(UI_ZOOM_MIN_PCT, UI_ZOOM_MAX_PCT);
        if next != self.data.ui_zoom_pct {
            self.data.ui_zoom_pct = next;
            self.dirty = true;
            true
        } else {
            false
        }
    }

    /// Step zoom by `delta` percentage points, clamped to the supported range.
    pub fn adjust_ui_zoom(&mut self, delta: i16) -> bool {
        let cur = self.ui_zoom_pct() as i16;
        let next = (cur + delta).clamp(UI_ZOOM_MIN_PCT as i16, UI_ZOOM_MAX_PCT as i16) as u16;
        self.set_ui_zoom_pct(next)
    }

    pub fn reset_ui_zoom(&mut self) -> bool {
        self.set_ui_zoom_pct(100)
    }

    pub fn is_light_theme(&self) -> bool {
        matches!(self.data.theme.to_ascii_lowercase().as_str(), "alabaster" | "light" | "daylight")
    }

    pub fn theme_name(&self) -> &'static str {
        match self.data.theme.to_ascii_lowercase().as_str() {
            "alabaster" | "light" | "daylight" => "alabaster",
            "high-contrast" | "high_contrast" | "hc" => "high-contrast",
            _ => "obsidian",
        }
    }

    pub fn set_theme(&mut self, theme: &str) -> bool {
        let norm = match theme.trim().to_ascii_lowercase().as_str() {
            "alabaster" | "light" | "daylight" => "alabaster",
            "high-contrast" | "high_contrast" | "hc" => "high-contrast",
            _ => "obsidian",
        };
        if self.data.theme != norm {
            self.data.theme = norm.to_owned();
            self.dirty = true;
            true
        } else {
            false
        }
    }

    pub fn toggle_theme(&mut self) -> &'static str {
        let next = match self.theme_name() {
            "obsidian" => "alabaster",
            "alabaster" => "high-contrast",
            _ => "obsidian",
        };
        self.set_theme(next);
        self.theme_name()
    }

    pub fn custom_name(&self, ip: Ipv4Addr) -> Option<&str> {
        self.data
            .device_names
            .get(&ip.to_string())
            .map(|s| s.as_str())
            .filter(|s| !s.trim().is_empty())
    }

    /// Friendly name shown in the console: user alias, then hostname/display
    /// name, then the raw IP.
    pub fn device_name(&self, device: &Device) -> String {
        if let Some(name) = self.custom_name(device.ip) {
            return name.to_owned();
        }
        if !device.display_name.trim().is_empty() {
            device.display_name.clone()
        } else {
            device.ip.to_string()
        }
    }

    /// Set or clear a device alias. Returns true when something changed.
    pub fn set_device_name(&mut self, ip: Ipv4Addr, name: &str) -> bool {
        let key = ip.to_string();
        let trimmed = name.trim();
        let before = self.data.device_names.get(&key).cloned();
        if trimmed.is_empty() {
            if before.is_some() {
                self.data.device_names.remove(&key);
                self.dirty = true;
                return true;
            }
            return false;
        }
        // Do not persist a redundant alias identical to the discovered name.
        if before.as_deref() == Some(trimmed) {
            return false;
        }
        if trimmed.chars().count() > 64 {
            let clipped: String = trimmed.chars().take(64).collect();
            self.data.device_names.insert(key, clipped);
        } else {
            self.data.device_names.insert(key, trimmed.to_owned());
        }
        self.dirty = true;
        true
    }

    pub fn is_finding_muted(&self, id: &str) -> bool {
        self.data.muted_findings.contains(id)
    }

    pub fn set_finding_muted(&mut self, id: &str, muted: bool) -> bool {
        if id.is_empty() {
            return false;
        }
        let changed = if muted {
            self.data.muted_findings.insert(id.to_owned())
        } else {
            self.data.muted_findings.remove(id)
        };
        if changed {
            self.dirty = true;
        }
        changed
    }

    pub fn toggle_finding_muted(&mut self, id: &str) -> bool {
        let next = !self.is_finding_muted(id);
        self.set_finding_muted(id, next);
        next
    }

    pub fn unmute_all(&mut self) {
        if !self.data.muted_findings.is_empty() {
            self.data.muted_findings.clear();
            self.dirty = true;
        }
    }

    /// Persist atomically. No-op when nothing changed.
    pub fn save_if_dirty(&mut self) -> Option<Result<(), String>> {
        if !self.dirty {
            return None;
        }
        Some(self.save())
    }

    pub fn save(&mut self) -> Result<(), String> {
        self.save_to(&self.path.clone())
    }

    pub fn save_to(&mut self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        let text = serde_json::to_string_pretty(&self.data).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, text.as_bytes()).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
        self.dirty = false;
        self.load_error = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "np-profile-test-{tag}-{}-{nanos}.json",
            std::process::id()
        ))
    }

    #[test]
    fn missing_profile_is_empty_and_clean() {
        let p = Profile::load_from(temp_path("missing"));
        assert!(p.data.device_names.is_empty());
        assert!(p.data.muted_findings.is_empty());
        assert!(p.load_error.is_none());
        assert!(!p.dirty);
    }

    #[test]
    fn names_and_mutes_roundtrip_atomically() {
        let path = temp_path("roundtrip");
        let mut p = Profile::load_from(path.clone());
        let ip = Ipv4Addr::new(192, 168, 1, 20);
        assert!(p.set_device_name(ip, "  Living room TV  "));
        assert_eq!(p.custom_name(ip), Some("Living room TV"));
        assert!(!p.set_device_name(ip, "Living room TV"));
        assert!(p.set_finding_muted("scan:192.168.1.20", true));
        assert!(p.is_finding_muted("scan:192.168.1.20"));
        assert!(p.save_if_dirty().unwrap().is_ok());
        assert!(!p.dirty);
        assert!(!path.with_extension("json.tmp").exists());

        let loaded = Profile::load_from(path.clone());
        assert!(loaded.load_error.is_none());
        assert_eq!(loaded.custom_name(ip), Some("Living room TV"));
        assert!(loaded.is_finding_muted("scan:192.168.1.20"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn clearing_a_name_removes_the_entry() {
        let path = temp_path("clear");
        let mut p = Profile::load_from(path);
        let ip = Ipv4Addr::new(10, 0, 0, 7);
        p.set_device_name(ip, "NAS");
        assert!(p.set_device_name(ip, "   "));
        assert_eq!(p.custom_name(ip), None);
        assert!(p.data.device_names.is_empty());
    }

    #[test]
    fn corrupt_profile_is_reported_not_fatal() {
        let path = temp_path("corrupt");
        std::fs::write(&path, "{not json").unwrap();
        let p = Profile::load_from(path.clone());
        assert!(p.load_error.is_some());
        assert!(p.data.device_names.is_empty());
        assert!(!p.dirty);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn long_alias_is_clipped_to_64_chars() {
        let path = temp_path("long");
        let mut p = Profile::load_from(path);
        let ip = Ipv4Addr::new(10, 0, 0, 8);
        let long = "x".repeat(100);
        p.set_device_name(ip, &long);
        assert_eq!(p.custom_name(ip).unwrap().chars().count(), 64);
    }

    #[test]
    fn zoom_is_bounded_persisted_and_resets() {
        let path = temp_path("zoom");
        let mut p = Profile::load_from(path.clone());
        assert_eq!(p.ui_zoom_pct(), 100);
        assert!((p.ui_zoom_factor() - 1.0).abs() < f32::EPSILON);
        assert!(!p.dirty);
        assert!(p.adjust_ui_zoom(UI_ZOOM_STEP_PCT as i16));
        assert_eq!(p.ui_zoom_pct(), 110);
        assert!(p.dirty);
        assert!(p.save_if_dirty().unwrap().is_ok());
        let loaded = Profile::load_from(path.clone());
        assert_eq!(loaded.ui_zoom_pct(), 110);
        assert!((loaded.ui_zoom_factor() - 1.1).abs() < 0.001);
        let mut clamped = loaded;
        assert!(clamped.adjust_ui_zoom(1000));
        assert_eq!(clamped.ui_zoom_pct(), UI_ZOOM_MAX_PCT);
        assert!(!clamped.adjust_ui_zoom(10));
        assert!(clamped.adjust_ui_zoom(-1000));
        assert_eq!(clamped.ui_zoom_pct(), UI_ZOOM_MIN_PCT);
        assert!(clamped.reset_ui_zoom());
        assert_eq!(clamped.ui_zoom_pct(), 100);
        assert!(!clamped.reset_ui_zoom());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn legacy_profile_keeps_names_and_mutes_while_adding_zoom() {
        let path = temp_path("old-format");
        std::fs::write(
            &path,
            r#"{"device_names":{"192.168.1.20":"Living room TV"},"muted_findings":["scan:192.168.1.20"]}"#,
        )
        .unwrap();
        let mut p = Profile::load_from(path.clone());
        assert!(p.load_error.is_none());
        assert_eq!(p.ui_zoom_pct(), 100);
        assert_eq!(p.custom_name(Ipv4Addr::new(192, 168, 1, 20)), Some("Living room TV"));
        assert!(p.is_finding_muted("scan:192.168.1.20"));
        assert!(p.adjust_ui_zoom(UI_ZOOM_STEP_PCT as i16));
        assert!(p.save_if_dirty().unwrap().is_ok());

        let reloaded = Profile::load_from(path.clone());
        assert!(reloaded.load_error.is_none());
        assert_eq!(reloaded.ui_zoom_pct(), 110);
        assert_eq!(reloaded.custom_name(Ipv4Addr::new(192, 168, 1, 20)), Some("Living room TV"));
        assert!(reloaded.is_finding_muted("scan:192.168.1.20"));
        assert_eq!(reloaded.data, p.data);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn unmute_all_marks_dirty_only_when_needed() {
        let mut p = Profile::default();
        p.set_finding_muted("a", true);
        p.set_finding_muted("b", true);
        p.dirty = false;
        p.unmute_all();
        assert!(p.dirty);
        assert!(p.data.muted_findings.is_empty());
        p.dirty = false;
        p.unmute_all();
        assert!(!p.dirty);
    }

    #[test]
    fn theme_persists_toggles_and_defaults_on_legacy_profile() {
        let path = temp_path("theme");
        std::fs::write(&path, r#"{"device_names":{},"muted_findings":[]}"#).unwrap();
        let mut p = Profile::load_from(path.clone());
        assert_eq!(p.theme_name(), "obsidian");
        assert!(!p.is_light_theme());
        assert_eq!(p.toggle_theme(), "alabaster");
        assert!(p.is_light_theme());
        assert!(p.save_if_dirty().unwrap().is_ok());
        let reloaded = Profile::load_from(path.clone());
        assert_eq!(reloaded.theme_name(), "alabaster");
        assert!(reloaded.is_light_theme());
        let _ = std::fs::remove_file(path);
    }
}
