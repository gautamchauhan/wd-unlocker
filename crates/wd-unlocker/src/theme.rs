use std::env;
use std::fs;
use std::path::PathBuf;
use std::thread;

use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::{OwnedValue, Value};

const PORTAL_DEST: &str = "org.freedesktop.portal.Desktop";
const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";
const PORTAL_SETTINGS_IFACE: &str = "org.freedesktop.portal.Settings";

fn unwrap_variant<'a>(mut val: &'a Value<'a>) -> &'a Value<'a> {
    while let Value::Value(inner) = val {
        val = inner.as_ref();
    }
    val
}

fn value_as_u32(val: &Value<'_>) -> Option<u32> {
    match unwrap_variant(val) {
        Value::U32(n) => Some(*n),
        _ => None,
    }
}

fn value_as_str<'a>(val: &'a Value<'a>) -> Option<&'a str> {
    match unwrap_variant(val) {
        Value::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

fn theme_name_is_dark(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower == "dark" || lower.ends_with("-dark") || lower.ends_with(":dark")
}

/// Resolve dark mode from XDG Desktop Portal `org.freedesktop.appearance/color-scheme`
/// (`1` = prefer dark, `2` = prefer light, `0` = no preference / default).
///
/// On Ubuntu and GNOME, Light/Default appearance reports `0`, so we check `GTK_THEME`
/// and GNOME interface keys before falling back to Light (`false`).
fn resolve_portal_color_scheme(
    portal_scheme: Option<u32>,
    gtk_env: Option<&str>,
    gnome_scheme: Option<&str>,
    gnome_gtk_theme: Option<&str>,
) -> Option<bool> {
    match portal_scheme {
        Some(1) => Some(true),
        Some(2) => Some(false),
        Some(0) => {
            if let Some(env_theme) = gtk_env {
                if !env_theme.trim().is_empty() && theme_name_is_dark(env_theme) {
                    return Some(true);
                }
            }
            if let Some(scheme) = gnome_scheme {
                match scheme.trim().to_ascii_lowercase().as_str() {
                    "prefer-dark" => return Some(true),
                    "prefer-light" => return Some(false),
                    _ => {}
                }
            }
            if let Some(gtk_theme) = gnome_gtk_theme {
                if !gtk_theme.trim().is_empty() {
                    return Some(theme_name_is_dark(gtk_theme));
                }
            }
            Some(false)
        }
        Some(_) => Some(false),
        None => None,
    }
}

fn parse_gtk_settings_ini(contents: &str) -> Option<bool> {
    let mut in_settings = true;
    let mut theme_dark: Option<bool> = None;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = &line[1..line.len() - 1];
            in_settings = section.trim().eq_ignore_ascii_case("Settings");
            continue;
        }
        if !in_settings {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("gtk-application-prefer-dark-theme") {
            match val.to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" => return Some(true),
                "0" | "false" | "no" => return Some(false),
                _ => {}
            }
        } else if key.eq_ignore_ascii_case("gtk-theme-name") && !val.is_empty() {
            theme_dark = Some(theme_name_is_dark(val));
        }
    }

    theme_dark
}

fn parse_kdeglobals_dark(contents: &str) -> Option<bool> {
    let mut in_general = false;
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = &line[1..line.len() - 1];
            in_general = section.trim().eq_ignore_ascii_case("General");
            continue;
        }
        if !in_general {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("ColorScheme") {
            let val = v.trim();
            if !val.is_empty() {
                return Some(val.to_ascii_lowercase().contains("dark"));
            }
        }
    }
    None
}

fn portal_read(conn: &Connection, namespace: &str, key: &str) -> Option<OwnedValue> {
    let reply = conn
        .call_method(
            Some(PORTAL_DEST),
            PORTAL_PATH,
            Some(PORTAL_SETTINGS_IFACE),
            "Read",
            &(namespace, key),
        )
        .ok()?;
    reply.body().deserialize::<OwnedValue>().ok()
}

fn config_home_dir() -> Option<PathBuf> {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"))
}

fn detect_from_env_and_files() -> bool {
    if let Ok(gtk_env) = env::var("GTK_THEME") {
        if !gtk_env.trim().is_empty() {
            return theme_name_is_dark(&gtk_env);
        }
    }

    if let Some(cfg_dir) = config_home_dir() {
        for rel in ["gtk-4.0/settings.ini", "gtk-3.0/settings.ini"] {
            if let Ok(contents) = fs::read_to_string(cfg_dir.join(rel)) {
                if let Some(dark) = parse_gtk_settings_ini(&contents) {
                    return dark;
                }
            }
        }
        if let Ok(contents) = fs::read_to_string(cfg_dir.join("kdeglobals")) {
            if let Some(dark) = parse_kdeglobals_dark(&contents) {
                return dark;
            }
        }
    }

    false
}

fn detect_system_dark_mode_with_conn(conn: &Connection) -> bool {
    let portal_scheme = portal_read(conn, "org.freedesktop.appearance", "color-scheme")
        .as_deref()
        .and_then(value_as_u32);

    let gtk_env = env::var("GTK_THEME").ok();
    let (gnome_scheme, gnome_gtk_theme) = if portal_scheme == Some(0) {
        let scheme = portal_read(conn, "org.gnome.desktop.interface", "color-scheme")
            .as_deref()
            .and_then(value_as_str)
            .map(str::to_owned);
        let gtk_theme = portal_read(conn, "org.gnome.desktop.interface", "gtk-theme")
            .as_deref()
            .and_then(value_as_str)
            .map(str::to_owned);
        (scheme, gtk_theme)
    } else {
        (None, None)
    };

    if let Some(dark) = resolve_portal_color_scheme(
        portal_scheme,
        gtk_env.as_deref(),
        gnome_scheme.as_deref(),
        gnome_gtk_theme.as_deref(),
    ) {
        return dark;
    }

    detect_from_env_and_files()
}

/// Detect whether the Linux desktop currently prefers dark mode.
///
/// Queries the XDG Desktop Portal (`org.freedesktop.portal.Settings`) over the
/// session D-Bus first, falling back to `GTK_THEME`, GTK `settings.ini`, and
/// KDE `kdeglobals`. Defaults to light mode (`false`) when no dark preference
/// is configured.
pub fn detect_system_dark_mode() -> bool {
    if let Ok(conn) = Connection::session() {
        return detect_system_dark_mode_with_conn(&conn);
    }
    detect_from_env_and_files()
}

/// Watch for live desktop appearance changes via `org.freedesktop.portal.Settings.SettingChanged`.
///
/// Fails silently on headless or minimal setups without a session bus or portal.
pub fn spawn_theme_watcher(on_change: impl Fn(bool) + Send + 'static) {
    let _ = thread::Builder::new()
        .name("wd-theme-watcher".to_string())
        .spawn(move || {
            let Ok(conn) = Connection::session() else {
                return;
            };
            let Ok(proxy) = Proxy::new(&conn, PORTAL_DEST, PORTAL_PATH, PORTAL_SETTINGS_IFACE)
            else {
                return;
            };
            let Ok(signals) = proxy.receive_signal("SettingChanged") else {
                return;
            };

            for msg in signals {
                let Ok((namespace, key, _value)) =
                    msg.body().deserialize::<(String, String, OwnedValue)>()
                else {
                    continue;
                };
                let is_theme_key = (namespace == "org.freedesktop.appearance"
                    && key == "color-scheme")
                    || (namespace == "org.gnome.desktop.interface"
                        && (key == "color-scheme" || key == "gtk-theme"));
                if is_theme_key {
                    let dark = detect_system_dark_mode_with_conn(&conn);
                    on_change(dark);
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn theme_name_dark_detection() {
        assert!(!theme_name_is_dark("Yaru"));
        assert!(!theme_name_is_dark("Adwaita"));
        assert!(!theme_name_is_dark(""));
        assert!(theme_name_is_dark("Yaru-dark"));
        assert!(theme_name_is_dark("Adwaita:dark"));
        assert!(theme_name_is_dark("Breeze-Dark"));
        assert!(theme_name_is_dark("Dark"));
    }

    #[test]
    fn portal_color_scheme_resolution() {
        assert_eq!(
            resolve_portal_color_scheme(Some(1), None, None, None),
            Some(true)
        );
        assert_eq!(
            resolve_portal_color_scheme(Some(2), None, None, None),
            Some(false)
        );
        assert_eq!(
            resolve_portal_color_scheme(Some(0), None, Some("default"), Some("Yaru")),
            Some(false)
        );
        assert_eq!(
            resolve_portal_color_scheme(Some(0), None, Some("prefer-dark"), Some("Yaru")),
            Some(true)
        );
        assert_eq!(
            resolve_portal_color_scheme(Some(0), None, Some("default"), Some("Yaru-dark")),
            Some(true)
        );
        assert_eq!(
            resolve_portal_color_scheme(
                Some(0),
                Some("Adwaita:dark"),
                Some("default"),
                Some("Yaru")
            ),
            Some(true)
        );
        assert_eq!(resolve_portal_color_scheme(None, None, None, None), None);
    }

    #[test]
    fn gtk_settings_ini_parsing() {
        assert_eq!(
            parse_gtk_settings_ini("[Settings]\ngtk-application-prefer-dark-theme=1\n"),
            Some(true)
        );
        assert_eq!(
            parse_gtk_settings_ini("[Settings]\ngtk-application-prefer-dark-theme = true\n"),
            Some(true)
        );
        assert_eq!(
            parse_gtk_settings_ini(
                "[Settings]\ngtk-application-prefer-dark-theme=0\ngtk-theme-name=Yaru-dark\n"
            ),
            Some(false)
        );
        assert_eq!(
            parse_gtk_settings_ini("# comment\n[Settings]\ngtk-theme-name=Yaru-dark\n"),
            Some(true)
        );
        assert_eq!(
            parse_gtk_settings_ini("[Settings]\ngtk-theme-name=Yaru\n"),
            Some(false)
        );
        assert_eq!(
            parse_gtk_settings_ini("[Other]\ngtk-application-prefer-dark-theme=1\n"),
            None
        );
    }

    #[test]
    fn kdeglobals_parsing() {
        assert_eq!(
            parse_kdeglobals_dark("[General]\nColorScheme=BreezeDark\n"),
            Some(true)
        );
        assert_eq!(
            parse_kdeglobals_dark("[General]\nColorScheme=BreezeLight\n"),
            Some(false)
        );
        assert_eq!(
            parse_kdeglobals_dark("[KDE]\nColorScheme=BreezeDark\n"),
            None
        );
    }

    #[test]
    fn unwrap_nested_variants() {
        let single = Value::U32(1);
        assert_eq!(value_as_u32(&single), Some(1));

        let double = Value::Value(Box::new(Value::U32(2)));
        assert_eq!(value_as_u32(&double), Some(2));

        let triple = Value::Value(Box::new(Value::Value(Box::new(Value::from("Yaru")))));
        assert_eq!(value_as_str(&triple), Some("Yaru"));
    }
}
