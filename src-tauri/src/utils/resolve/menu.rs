//! Route interactive macOS Quit through the same controlled cleanup as the tray.
use crate::{core::handle::Handle, feat, process::AsyncHandler};
use tauri::{
    AppHandle,
    menu::{AboutMetadata, Menu, MenuItem, PredefinedMenuItem, Submenu},
};

const QUIT: &str = "ts-clash-controlled-quit";

pub(crate) fn install(app: &AppHandle) -> tauri::Result<()> {
    let menu = Menu::default(app)?;
    let name = app.config().product_name.as_deref().unwrap_or("Claude Clash");
    let about = AboutMetadata {
        name: Some(name.to_owned()),
        version: Some(app.package_info().version.to_string()),
        copyright: app.config().bundle.copyright.clone(),
        authors: app.config().bundle.publisher.clone().map(|publisher| vec![publisher]),
        ..Default::default()
    };
    let application = Submenu::with_items(
        app,
        name,
        true,
        &[
            &PredefinedMenuItem::about(app, None, Some(about))?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::services(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::hide(app, None)?,
            &PredefinedMenuItem::hide_others(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &MenuItem::with_id(app, QUIT, format!("Quit {name}"), true, Some("Cmd+Q"))?,
        ],
    )?;
    // Tauri's macOS default starts with the application submenu. Keep File/Edit/Window/Help.
    menu.remove_at(0)?;
    menu.insert(&application, 0)?;
    app.set_menu(menu)?;
    app.on_menu_event(|_, event| {
        if event.id().as_ref() == QUIT && !Handle::global().is_exiting() {
            AsyncHandler::spawn(|| async {
                feat::quit().await;
            });
        }
    });
    Ok(())
}
