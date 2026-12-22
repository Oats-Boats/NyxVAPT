#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use tauri::Manager;

struct BackendProcess(Mutex<Option<Child>>);

#[cfg(target_os = "windows")]
fn apply_win11_backdrop(window: &tauri::WebviewWindow) {
    use window_vibrancy::apply_mica;
    let _ = apply_mica(window, Some(true));
}

#[cfg(not(target_os = "windows"))]
fn apply_win11_backdrop(_window: &tauri::WebviewWindow) {}

fn main() {
    tauri::Builder::default()
        .manage(BackendProcess(Mutex::new(None)))
        .setup(|app| {
            if let Some(win) = app.get_webview_window("main") {
                apply_win11_backdrop(&win);
            }
            let child = Command::new("python")
                .args(["-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", "8765"])
                .current_dir("../backend")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .ok();
            if let Some(state) = app.try_state::<BackendProcess>() {
                *state.0.lock().unwrap() = child;
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::Destroyed = event {
                if let Some(state) = window.try_state::<BackendProcess>() {
                    if let Some(mut child) = state.0.lock().unwrap().take() {
                        let _ = child.kill();
                    }
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running NyxVAPT");
}