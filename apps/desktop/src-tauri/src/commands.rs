use std::io::{IsTerminal, Read};
use std::sync::Mutex;

use tauri::{AppHandle, State};
use tauri_plugin_dialog::DialogExt;

use crate::read_model::{
    DesktopRepository, FileChangeView, FileView, HistoryView, ReadModelError, RepositoryOverview,
    SnapshotDetails,
};

#[derive(Default)]
struct AppState {
    // This mutex protects only replacement of the selected repository. Reads
    // clone the PathBuf-backed adapter and release the guard before any I/O,
    // so repository traversals do not serialize on it.
    repository: Mutex<Option<DesktopRepository>>,
}

fn state_error() -> ReadModelError {
    ReadModelError {
        kind: "repository_error".into(),
        message: "Desktop repository state is unavailable.".into(),
    }
}

fn no_repository() -> ReadModelError {
    ReadModelError {
        kind: "no_repository".into(),
        message: "Choose a src-control repository first.".into(),
    }
}

fn selected_repository(state: &State<'_, AppState>) -> Result<DesktopRepository, ReadModelError> {
    let guard = state.repository.lock().map_err(|_| state_error())?;
    guard.as_ref().cloned().ok_or_else(no_repository)
}

fn task_error(_error: impl std::fmt::Display) -> ReadModelError {
    ReadModelError {
        kind: "repository_error".into(),
        message: "The desktop repository query could not be completed.".into(),
    }
}

#[tauri::command]
async fn choose_repository(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Option<RepositoryOverview>, ReadModelError> {
    let (sender, mut receiver) = tauri::async_runtime::channel(1);
    app.dialog()
        .file()
        .set_title("Open src-control repository")
        .pick_folder(move |selected| {
            let _ = sender.try_send(selected);
        });
    let selected = receiver.recv().await.flatten();
    let Some(selected) = selected else {
        return Ok(None);
    };
    let path = selected.into_path().map_err(|_error| ReadModelError {
        kind: "invalid_selection".into(),
        message: "The selected folder could not be opened.".into(),
    })?;
    let (repository, overview) = tauri::async_runtime::spawn_blocking(move || {
        let repository = DesktopRepository::open(path)?;
        let overview = repository.overview()?;
        Ok::<_, ReadModelError>((repository, overview))
    })
    .await
    .map_err(task_error)??;
    *state.repository.lock().map_err(|_| state_error())? = Some(repository);
    Ok(Some(overview))
}

#[tauri::command]
async fn select_reference(
    state: State<'_, AppState>,
    reference_id: String,
) -> Result<HistoryView, ReadModelError> {
    let repository = selected_repository(&state)?;
    tauri::async_runtime::spawn_blocking(move || repository.select_reference(&reference_id))
        .await
        .map_err(task_error)?
}

#[tauri::command]
async fn snapshot_details(
    state: State<'_, AppState>,
    snapshot_id: String,
) -> Result<SnapshotDetails, ReadModelError> {
    let repository = selected_repository(&state)?;
    tauri::async_runtime::spawn_blocking(move || repository.snapshot_details(&snapshot_id))
        .await
        .map_err(task_error)?
}

#[tauri::command]
async fn read_file(
    state: State<'_, AppState>,
    snapshot_id: String,
    path: String,
) -> Result<FileView, ReadModelError> {
    let repository = selected_repository(&state)?;
    tauri::async_runtime::spawn_blocking(move || repository.read_file(&snapshot_id, &path))
        .await
        .map_err(task_error)?
}

#[tauri::command]
async fn compare_first_parent(
    state: State<'_, AppState>,
    snapshot_id: String,
    path: String,
) -> Result<FileChangeView, ReadModelError> {
    let repository = selected_repository(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        repository.compare_first_parent(&snapshot_id, &path)
    })
    .await
    .map_err(task_error)?
}

const MAX_REPORT_BYTES: u64 = 16 * 1024 * 1024;

fn read_report(source: impl Read) -> Result<String, ()> {
    let mut report = String::new();
    source
        .take(MAX_REPORT_BYTES + 1)
        .read_to_string(&mut report)
        .map_err(|_| ())?;
    if report.is_empty() || report.len() as u64 > MAX_REPORT_BYTES {
        return Err(());
    }
    Ok(report)
}

struct Review(Option<Mutex<Option<String>>>);

/// Never let the WebView initiate a read from stdin or replay the report.
#[tauri::command]
fn agent_review(state: State<'_, Review>) -> Result<Option<String>, ()> {
    state
        .0
        .as_ref()
        .map(|report| report.lock().map_err(|_| ())?.take().ok_or(()))
        .transpose()
}

pub fn run() {
    let mut context = tauri::generate_context!();
    let app = tauri::Builder::default();
    let app = if std::env::args_os().skip(1).eq(["--agent-review"]) {
        context.config_mut().app.windows[0].incognito = true;
        // A development server must never receive local proposal contents.
        let report = if tauri::is_dev() || std::io::stdin().is_terminal() {
            None
        } else {
            read_report(std::io::stdin().lock()).ok()
        };
        app.manage(Review(Some(Mutex::new(report))))
            .invoke_handler(tauri::generate_handler![agent_review])
    } else {
        app.plugin(tauri_plugin_dialog::init())
            .manage(AppState::default())
            .manage(Review(None))
            .invoke_handler(tauri::generate_handler![
                agent_review,
                choose_repository,
                select_reference,
                snapshot_details,
                read_file,
                compare_first_parent
            ])
    };
    app.run(context).expect("failed to run src-control desktop");
}

#[test]
fn only_nonempty_bounded_utf8_reports_cross_ipc() {
    assert_eq!(read_report("✓".as_bytes()).unwrap(), "✓");
    assert!(read_report(&[][..]).is_err());
    assert!(read_report(&[0xff][..]).is_err());
    assert!(read_report(std::io::repeat(b'x')).is_err());
}
