#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[macro_use(tr)]
extern crate clyntis_desktop_model;

mod app;
mod engine;
mod keychain;
mod platform;
mod updates;
#[cfg(windows)]
mod windows_autostart;
#[cfg(windows)]
mod windows_diagnostics;

use app::Desktop;
use tauri::{
    Emitter, Manager, State, Wry,
    menu::{Menu, MenuItem},
    tray::{TrayIconBuilder, TrayIconEvent},
};

/// Tray menu entries: id, Chinese and English label.
const TRAY_ITEMS: [(&str, &str, &str); 6] = [
    ("show", "显示 Clyntis", "Show Clyntis"),
    ("toggle", "启动 / 停止", "Start / Stop"),
    ("rule", "规则模式", "Rule mode"),
    ("global", "全局模式", "Global mode"),
    ("direct", "直连模式", "Direct mode"),
    ("quit", "退出", "Quit"),
];

/// The tray menu items, relabelled when the interface language changes.
struct TrayLabels(Vec<MenuItem<Wry>>);

fn tray_label(index: usize) -> &'static str {
    let (_, zh, en) = TRAY_ITEMS[index];
    if clyntis_desktop_model::i18n::english() {
        en
    } else {
        zh
    }
}

/// The interface language in effect (`zh` or `en`): the window resolves
/// "follow the system" and reports it here for the tray and messages.
#[tauri::command]
fn set_language(labels: State<'_, TrayLabels>, language: String) {
    clyntis_desktop_model::i18n::set(&language);
    for (index, item) in labels.0.iter().enumerate() {
        let _ = item.set_text(tray_label(index));
    }
}

#[cfg(target_os = "macos")]
const TRAY_ICON: &[u8] = include_bytes!("../icons/clyntis-v3/tray-template.png");
#[cfg(not(target_os = "macos"))]
const TRAY_ICON: &[u8] = include_bytes!("../icons/clyntis-v3/64x64.png");

fn main() {
    #[cfg(windows)]
    if let Some(code) = windows_diagnostics::run_if_requested() {
        std::process::exit(code);
    }
    let autostart = tauri_plugin_autostart::Builder::new();
    #[cfg(target_os = "macos")]
    let autostart = autostart.macos_launcher(tauri_plugin_autostart::MacosLauncher::LaunchAgent);

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| show(app)))
        .plugin(tauri_plugin_dialog::init())
        .plugin(autostart.build())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .invoke_handler(tauri::generate_handler![
            app::snapshot,
            app::start,
            app::stop,
            app::set_capture,
            app::set_mode,
            app::inspect_profile_file,
            app::import_profile,
            app::export_encrypted,
            app::cos_credentials,
            app::save_cos_credentials,
            app::delete_cos_credentials,
            app::publish_target,
            app::publish_encrypted,
            app::add_subscription,
            app::import_node_links,
            app::import_tailscale_node,
            app::profile_nodes,
            app::add_profile_links,
            app::add_profile_tailscale,
            app::export_profile_links,
            app::update_profile_nodes,
            app::read_profile,
            app::save_profile,
            app::check_yaml,
            app::select_profile,
            app::delete_profile,
            app::update_subscription,
            app::apply_pending,
            app::rollback_profile,
            app::save_settings,
            app::custom_rules,
            app::save_custom_rules,
            app::test_route,
            app::dns_leak_audit,
            app::dns_leak_test,
            app::proxies,
            app::adblock_status,
            app::allow_adblock_domain,
            app::rewrite_status,
            app::network_status,
            app::select_proxy,
            app::probe_proxy,
            app::connections,
            app::traffic_details,
            app::close_connection,
            app::requests,
            app::request_detail,
            app::clear_requests,
            app::export_requests,
            app::mitm_info,
            app::generate_mitm_ca,
            app::trust_mitm_ca,
            app::export_mitm_ca,
            app::clear_mitm_bypass,
            app::clear_logs,
            app::export_logs,
            app::install_service,
            app::uninstall_service,
            app::quit,
            updates::app_update_state,
            updates::check_app_update,
            updates::download_app_update,
            updates::install_app_update,
            set_language
        ])
        .setup(|app| {
            let desktop = Desktop::new(app.handle().clone(), app.path().app_data_dir()?)?;
            // Until the window reports the system language, a chosen one applies.
            clyntis_desktop_model::i18n::set(&desktop.language());
            #[cfg(windows)]
            if let Err(error) = desktop.reconcile_autostart() {
                desktop.report(&error);
            }
            app.manage(desktop);
            app.manage(updates::Updates::default());
            let items = TRAY_ITEMS
                .iter()
                .enumerate()
                .map(|(index, (id, _, _))| {
                    MenuItem::with_id(app, *id, tray_label(index), true, None::<&str>)
                })
                .collect::<tauri::Result<Vec<_>>>()?;
            let entries: Vec<&dyn tauri::menu::IsMenuItem<Wry>> = items
                .iter()
                .map(|item| item as &dyn tauri::menu::IsMenuItem<Wry>)
                .collect();
            let menu = Menu::with_items(app, &entries)?;
            app.manage(TrayLabels(items));
            let tray_icon = tauri::image::Image::from_bytes(TRAY_ICON)?;
            // A still icon: animating it at 24 fps kept the app at ~16% CPU
            // and out of App Nap for as long as it was connected.
            TrayIconBuilder::new()
                .icon(tray_icon)
                .icon_as_template(cfg!(target_os = "macos"))
                .tooltip("Clyntis")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_tray_icon_event(|tray, event| {
                    if tray_click_shows_window(&event) {
                        show(tray.app_handle());
                    }
                })
                .on_menu_event(|app, event| {
                    let app = app.clone();
                    let id = event.id().as_ref().to_owned();
                    if id == "show" {
                        show(&app);
                        return;
                    }
                    tauri::async_runtime::spawn(async move {
                        let state = app.state::<Desktop>();
                        let result = match id.as_str() {
                            "toggle" => state.toggle().await,
                            "rule" | "global" | "direct" => state.mode(&id).await,
                            "quit" => {
                                state.exit().await;
                                return;
                            }
                            _ => Ok(()),
                        };
                        if let Err(error) = result {
                            state.report(&error);
                        }
                    });
                })
                .build(app)?;
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                app::background(handle).await;
            });
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(updates::background(handle));
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
                // The page stops polling while nobody can see it.
                let _ = window.emit("window-visible", false);
            }
        })
        .build(tauri::generate_context!())
        .expect("cannot initialize Clyntis desktop")
        .run(|app, event| {
            if let tauri::RunEvent::ExitRequested { api, .. } = event {
                let state = app.state::<Desktop>();
                if !state.exiting.load(std::sync::atomic::Ordering::SeqCst) {
                    api.prevent_exit();
                    let app = app.clone();
                    tauri::async_runtime::spawn(async move {
                        app.state::<Desktop>().exit().await;
                    });
                }
            }
        });
}

#[cfg(windows)]
fn tray_click_shows_window(event: &TrayIconEvent) -> bool {
    matches!(
        event,
        TrayIconEvent::Click {
            button: tauri::tray::MouseButton::Left,
            button_state: tauri::tray::MouseButtonState::Up,
            ..
        }
    )
}

#[cfg(not(windows))]
fn tray_click_shows_window(event: &TrayIconEvent) -> bool {
    matches!(event, TrayIconEvent::Click { .. })
}

fn show(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        let _ = window.emit("window-visible", true);
    }
}

#[cfg(all(test, windows))]
mod windows_tray_tests {
    use super::*;
    use tauri::tray::{MouseButton, MouseButtonState};

    fn click(button: MouseButton, button_state: MouseButtonState) -> TrayIconEvent {
        TrayIconEvent::Click {
            id: "test-tray".into(),
            position: tauri::PhysicalPosition::new(0.0, 0.0),
            rect: tauri::Rect {
                position: tauri::PhysicalPosition::new(0, 0).into(),
                size: tauri::PhysicalSize::new(16, 16).into(),
            },
            button,
            button_state,
        }
    }

    #[test]
    fn right_click_never_focuses_window_or_dismisses_native_menu() {
        for state in [MouseButtonState::Down, MouseButtonState::Up] {
            assert!(!tray_click_shows_window(&click(MouseButton::Right, state)));
        }
        assert!(!tray_click_shows_window(&click(
            MouseButton::Left,
            MouseButtonState::Down
        )));
        assert!(tray_click_shows_window(&click(
            MouseButton::Left,
            MouseButtonState::Up
        )));
    }
}
