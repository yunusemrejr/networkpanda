//! Local, user-owned annotations: friendly device names and muted findings.
//!
//! Stored as a small JSON document under the XDG config directory and written
//! atomically (temp file + rename) so a crash can never leave a half file.

use np_core::model::Device;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

pub const UI_ZOOM_MIN_PCT: u16 = 80;
pub const UI_ZOOM_MAX_PCT: u16 = 150;
pub const UI_ZOOM_STEP_PCT: u16 = 10;
pub const MAX_PROFILE_BYTES: u64 = 512 * 1024;
pub const MAX_CUSTOM_DASHBOARDS: usize = 16;
pub const MAX_WIDGETS_PER_DASHBOARD: usize = 24;

fn default_ui_zoom_pct() -> u16 {
    100
}

fn default_theme() -> String {
    "obsidian".to_owned()
}

fn default_widget_span() -> u8 {
    6
}

fn default_time_window_secs() -> u16 {
    120
}

fn default_auto_scan_interval_secs() -> u64 {
    300
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedWidget {
    pub kind: String,
    #[serde(default = "default_widget_span")]
    pub span: u8,
    #[serde(default)]
    pub title_override: Option<String>,
    #[serde(default)]
    pub device_filter: Option<String>,
}

impl Default for SavedWidget {
    fn default() -> Self {
        Self {
            kind: "throughput".to_owned(),
            span: default_widget_span(),
            title_override: None,
            device_filter: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SavedDashboard {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub subtitle: String,
    #[serde(default)]
    pub widgets: Vec<SavedWidget>,
}

impl SavedDashboard {
    pub fn clamp_bounds(&mut self) {
        self.id = self.id.trim().chars().take(48).collect();
        self.title = self.title.trim().chars().take(64).collect();
        self.subtitle = self.subtitle.trim().chars().take(120).collect();
        self.widgets.truncate(MAX_WIDGETS_PER_DASHBOARD);
        for w in &mut self.widgets {
            w.kind = w.kind.trim().chars().take(48).collect();
            w.span = w.span.clamp(1, 12);
            if let Some(ref mut t) = w.title_override {
                *t = t.trim().chars().take(64).collect();
                if t.is_empty() {
                    w.title_override = None;
                }
            }
        }
    }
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
    #[serde(default)]
    pub custom_dashboards: Vec<SavedDashboard>,
    #[serde(default)]
    pub active_dashboard_id: Option<String>,
    #[serde(default = "default_time_window_secs")]
    pub time_window_secs: u16,
    #[serde(default = "default_auto_scan_interval_secs")]
    pub auto_scan_interval_secs: u64,
}

impl Default for ProfileData {
    fn default() -> Self {
        Self {
            device_names: BTreeMap::new(),
            muted_findings: BTreeSet::new(),
            ui_zoom_pct: default_ui_zoom_pct(),
            theme: default_theme(),
            custom_dashboards: Vec::new(),
            active_dashboard_id: None,
            time_window_secs: default_time_window_secs(),
            auto_scan_interval_secs: default_auto_scan_interval_secs(),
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
        match std::fs::File::open(&profile.path) {
            Ok(file) => {
                let mut buf = Vec::new();
                match file.take(MAX_PROFILE_BYTES + 1).read_to_end(&mut buf) {
                    Ok(n) if n as u64 > MAX_PROFILE_BYTES => {
                        profile.load_error = Some(format!(
                            "saved profile exceeds {} KiB limit; using an empty profile",
                            MAX_PROFILE_BYTES / 1024
                        ));
                    }
                    Ok(_) => match serde_json::from_slice::<ProfileData>(&buf) {
                        Ok(mut data) => {
                            data.custom_dashboards.truncate(MAX_CUSTOM_DASHBOARDS);
                            for d in &mut data.custom_dashboards {
                                d.clamp_bounds();
                            }
                            data.auto_scan_interval_secs = data.auto_scan_interval_secs.clamp(30, 3600);
                            profile.data = data;
                        }
                        Err(e) => {
                            profile.load_error = Some(format!(
                                "could not read saved names/mutes ({e}); using an empty profile"
                            ));
                        }
                    },
                    Err(e) => {
                        profile.load_error = Some(format!("could not read saved profile ({e})"));
                    }
                }
            }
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

    pub fn custom_dashboards(&self) -> &[SavedDashboard] {
        &self.data.custom_dashboards
    }

    pub fn upsert_custom_dashboard(&mut self, mut dash: SavedDashboard) -> bool {
        dash.clamp_bounds();
        if dash.id.is_empty() || dash.title.is_empty() {
            return false;
        }
        if let Some(existing) = self.data.custom_dashboards.iter_mut().find(|d| d.id == dash.id) {
            if *existing == dash {
                return false;
            }
            *existing = dash;
            self.dirty = true;
            return true;
        }
        if self.data.custom_dashboards.len() >= MAX_CUSTOM_DASHBOARDS {
            return false;
        }
        self.data.custom_dashboards.push(dash);
        self.dirty = true;
        true
    }

    pub fn delete_custom_dashboard(&mut self, id: &str) -> bool {
        let before = self.data.custom_dashboards.len();
        self.data.custom_dashboards.retain(|d| d.id != id);
        let removed = self.data.custom_dashboards.len() != before;
        if removed {
            if self.data.active_dashboard_id.as_deref() == Some(id) {
                self.data.active_dashboard_id = None;
            }
            self.dirty = true;
        }
        removed
    }

    pub fn active_dashboard_id(&self) -> Option<&str> {
        self.data.active_dashboard_id.as_deref()
    }

    pub fn set_active_dashboard(&mut self, id: Option<String>) -> bool {
        let next = id.and_then(|s| {
            let t: String = s.trim().chars().take(48).collect();
            if t.is_empty() { None } else { Some(t) }
        });
        if self.data.active_dashboard_id != next {
            self.data.active_dashboard_id = next;
            self.dirty = true;
            true
        } else {
            false
        }
    }

    pub fn time_window_secs(&self) -> u16 {
        match self.data.time_window_secs {
            60 | 120 | 300 | 600 | 0 => self.data.time_window_secs,
            _ => 300,
        }
    }

    pub fn set_time_window_secs(&mut self, secs: u16) -> bool {
        let norm = match secs {
            60 | 120 | 300 | 600 | 0 => secs,
            _ => 300,
        };
        if self.data.time_window_secs != norm {
            self.data.time_window_secs = norm;
            self.dirty = true;
            true
        } else {
            false
        }
    }

    pub fn auto_scan_interval_secs(&self) -> u64 {
        self.data.auto_scan_interval_secs.clamp(30, 3600)
    }

    pub fn set_auto_scan_interval_secs(&mut self, secs: u64) -> bool {
        let norm = secs.clamp(30, 3600);
        if self.data.auto_scan_interval_secs != norm {
            self.data.auto_scan_interval_secs = norm;
            self.dirty = true;
            true
        } else {
            false
        }
    }

    pub fn save_to(&mut self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        let text = serde_json::to_string_pretty(&self.data).map_err(|e| e.to_string())?;
        let pid = std::process::id();
        let fname = path
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or("profile.json");
        let tmp = path.with_file_name(format!(".{fname}.{pid}.tmp"));
        let mut file = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
        file.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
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

    #[test]
    fn oversized_profile_is_rejected_without_clobbering() {
        let path = temp_path("oversized");
        let blob = vec![b' '; (MAX_PROFILE_BYTES + 64) as usize];
        std::fs::write(&path, blob).unwrap();
        let p = Profile::load_from(path.clone());
        assert!(p.load_error.is_some());
        assert!(!p.dirty);
        assert!(p.data.device_names.is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn custom_dashboards_crud_bounds_and_settings_roundtrip() {
        let path = temp_path("dashboards");
        let mut p = Profile::load_from(path.clone());
        assert_eq!(p.time_window_secs(), 120);
        assert_eq!(p.auto_scan_interval_secs(), 300);
        assert!(p.set_time_window_secs(600));
        assert_eq!(p.time_window_secs(), 600);
        assert!(p.set_auto_scan_interval_secs(10));
        assert_eq!(p.auto_scan_interval_secs(), 30);
        assert!(p.set_auto_scan_interval_secs(9000));
        assert_eq!(p.auto_scan_interval_secs(), 3600);

        // Widget cap (24) & span clamp (1..=12)
        let many_widgets: Vec<SavedWidget> = (0..32)
            .map(|i| SavedWidget {
                kind: format!("w{i}"),
                span: 99,
                title_override: None,
                device_filter: None,
            })
            .collect();
        let d0 = SavedDashboard {
            id: "custom-1".to_owned(),
            title: "WAN Ops".to_owned(),
            subtitle: "Edge view".to_owned(),
            widgets: many_widgets,
        };
        assert!(p.upsert_custom_dashboard(d0));
        assert_eq!(p.custom_dashboards().len(), 1);
        assert_eq!(p.custom_dashboards()[0].widgets.len(), MAX_WIDGETS_PER_DASHBOARD);
        assert_eq!(p.custom_dashboards()[0].widgets[0].span, 12);
        assert!(p.set_active_dashboard(Some("custom-1".to_owned())));

        // Dashboard cap (16)
        for i in 2..=20 {
            let ok = p.upsert_custom_dashboard(SavedDashboard {
                id: format!("custom-{i}"),
                title: format!("Board {i}"),
                subtitle: String::new(),
                widgets: vec![],
            });
            if i <= MAX_CUSTOM_DASHBOARDS {
                assert!(ok);
            } else {
                assert!(!ok);
            }
        }
        assert_eq!(p.custom_dashboards().len(), MAX_CUSTOM_DASHBOARDS);
        assert!(p.save_if_dirty().unwrap().is_ok());

        let mut reloaded = Profile::load_from(path.clone());
        assert!(reloaded.load_error.is_none());
        assert_eq!(reloaded.time_window_secs(), 600);
        assert_eq!(reloaded.auto_scan_interval_secs(), 3600);
        assert_eq!(reloaded.active_dashboard_id(), Some("custom-1"));
        assert_eq!(reloaded.custom_dashboards().len(), MAX_CUSTOM_DASHBOARDS);
        assert!(reloaded.delete_custom_dashboard("custom-1"));
        assert_eq!(reloaded.active_dashboard_id(), None);
        assert_eq!(reloaded.custom_dashboards().len(), MAX_CUSTOM_DASHBOARDS - 1);
        let _ = std::fs::remove_file(path);
    }
}
