//! Fenêtre du Quick Support : affiche l'ID à communiquer au technicien.
//! Sa fermeture arrête le Quick Support. Boîtes natives, comme le
//! consentement : `MessageBox` sous Windows, `osascript` sous macOS, zenity
//! ou kdialog sous Linux ; à défaut, le terminal.

#[cfg(not(windows))]
use std::process::Command;

pub const TITLE: &str = "Creamote : assistance à distance";

/// Texte de la fenêtre principale.
pub fn id_message(org: &str, device_id: &str) -> String {
    let org: String = org.chars().filter(|c| !c.is_control()).collect();
    format!(
        "Assistance à distance par « {org} »\n\n\
         Votre ID : {device_id}\n\n\
         Communiquez cet ID au technicien. Chaque demande de connexion vous sera \
         soumise : vous pourrez l'accepter ou la refuser.\n\n\
         Fermez cette fenêtre pour arrêter l'assistance."
    )
}

/// Affiche `text` jusqu'à ce que l'utilisateur ferme la fenêtre. Sans moyen
/// d'affichage, attend indéfiniment (arrêt par Ctrl+C dans le terminal).
pub fn show(text: &str, button: &str) {
    if !platform(text, button) {
        println!("\n=== {TITLE} ===\n{text}\n(Ctrl+C pour arrêter)");
        loop {
            std::thread::park();
        }
    }
}

#[cfg(target_os = "linux")]
fn platform(text: &str, button: &str) -> bool {
    if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
        return false;
    }
    let zenity = Command::new("zenity")
        .args([
            "--info",
            "--no-markup",
            "--title",
            TITLE,
            "--text",
            text,
            "--ok-label",
            button,
        ])
        .status();
    if zenity.is_ok() {
        return true;
    }
    Command::new("kdialog")
        .args(["--title", TITLE, "--msgbox", text])
        .status()
        .is_ok()
}

#[cfg(target_os = "macos")]
fn platform(text: &str, button: &str) -> bool {
    // Texte en argument : aucune interprétation AppleScript.
    Command::new("osascript")
        .args([
            "-e",
            "on run argv",
            "-e",
            "display dialog (item 1 of argv) with title (item 2 of argv) \
             buttons {(item 3 of argv)} default button 1",
            "-e",
            "end run",
            text,
            TITLE,
            button,
        ])
        .status()
        .is_ok()
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn platform(text: &str, _button: &str) -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{
        MB_ICONINFORMATION, MB_OK, MB_SETFOREGROUND, MessageBoxW,
    };
    use windows::core::HSTRING;
    let (title, body) = (HSTRING::from(TITLE), HSTRING::from(text));
    // SAFETY : chaînes UTF-16 terminées par zéro, valides pendant l'appel.
    unsafe {
        MessageBoxW(
            None,
            &body,
            &title,
            MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND,
        );
    }
    true
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn platform(_text: &str, _button: &str) -> bool {
    false
}

/// Windows : détache la console ouverte par un double-clic (le Quick
/// Support n'a qu'une boîte de dialogue). Lancé depuis un terminal, garde
/// la console et ses journaux.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn hide_own_console() {
    use windows::Win32::System::Console::{FreeConsole, GetConsoleProcessList};
    let mut pids = [0u32; 2];
    // SAFETY : tampon valide de 2 entrées.
    let count = unsafe { GetConsoleProcessList(&mut pids) };
    if count == 1 {
        // SAFETY : sans argument ; la console n'appartient qu'à ce processus.
        let _ = unsafe { FreeConsole() };
    }
}

#[cfg(not(windows))]
pub fn hide_own_console() {}

/// Nom de l'utilisateur de la session.
pub fn user_name() -> String {
    std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #[test]
    fn message_strips_control_characters() {
        let m = super::id_message("Acme\n\u{7}SAS", "123 456 789");
        assert!(m.contains("« AcmeSAS »"));
        assert!(m.contains("Votre ID : 123 456 789"));
    }
}
