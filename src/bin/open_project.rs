// SPDX-License-Identifier: MIT
//! Explicit project opening uses an editor association separate from folder
//! navigation (`application/x-enzimos-project`). It never trusts project
//! configuration, starts tasks or changes the `inode/directory` handler.
use serde_json::{Value, json};
use std::{
    ffi::{CString, OsStr, c_char, c_int, c_void},
    process::ExitCode,
};

const MIME: &str = "application/x-enzimos-project";

#[link(name = "gio-2.0")]
#[link(name = "gobject-2.0")]
#[link(name = "glib-2.0")]
#[allow(
    unsafe_code,
    reason = "Declares GIO desktop application launch and GObject ownership APIs."
)]
unsafe extern "C" {
    fn g_app_info_get_default_for_type(
        content_type: *const c_char,
        must_support_uris: c_int,
    ) -> *mut c_void;
    fn g_app_info_supports_files(app: *mut c_void) -> c_int;
    fn g_app_info_launch(
        app: *mut c_void,
        files: *mut c_void,
        context: *mut c_void,
        error: *mut *mut c_void,
    ) -> c_int;
    fn g_app_launch_context_new() -> *mut c_void;
    fn g_file_new_for_path(path: *const c_char) -> *mut c_void;
    fn g_list_append(list: *mut c_void, data: *mut c_void) -> *mut c_void;
    fn g_list_free(list: *mut c_void);
    fn g_object_unref(object: *mut c_void);
    fn g_error_free(error: *mut c_void);
}

#[allow(
    unsafe_code,
    reason = "GIO desktop launcher and GLib object ownership ABI."
)]
fn open(directory: &OsStr) -> Value {
    let invalid = json!({"schema": 1, "status": "invalid-directory"});
    let Ok(path) = std::fs::canonicalize(directory) else {
        return invalid;
    };
    if !path.is_dir() {
        return invalid;
    }
    let Ok(path) = CString::new(path.as_os_str().as_encoded_bytes()) else {
        return invalid;
    };
    let mime = CString::new(MIME).unwrap();
    unsafe {
        let app = g_app_info_get_default_for_type(mime.as_ptr(), 0);
        if app.is_null() {
            return json!({"schema": 1, "status": "no-project-handler", "association": MIME});
        }
        if g_app_info_supports_files(app) == 0 {
            g_object_unref(app);
            return json!({"schema": 1, "status": "handler-does-not-accept-files", "association": MIME});
        }
        let file = g_file_new_for_path(path.as_ptr());
        let files = g_list_append(std::ptr::null_mut(), file);
        let context = g_app_launch_context_new();
        let mut error = std::ptr::null_mut();
        let accepted = g_app_info_launch(app, files, context, &mut error) != 0;
        if !error.is_null() {
            g_error_free(error);
        }
        g_list_free(files);
        g_object_unref(file);
        g_object_unref(context);
        g_object_unref(app);
        if !accepted {
            return json!({"schema": 1, "status": "launch-failed", "association": MIME});
        }
    }
    json!({"schema": 1, "status": "launched", "association": MIME, "project_trust_changed": false, "project_tasks_started_by_helper": false})
}

#[allow(unsafe_code, reason = "Linux syscall ABI (geteuid).")]
fn main() -> ExitCode {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let [directory] = args.as_slice() else {
        eprintln!("usage: enzimos-open-project DIRECTORY");
        return ExitCode::from(2);
    };
    let result = if unsafe { libc::geteuid() } == 0 {
        json!({"schema": 1, "status": "ordinary-user-required"})
    } else {
        open(directory)
    };
    println!("{result}");
    match result["status"].as_str() {
        Some("launched") => ExitCode::SUCCESS,
        Some("no-project-handler") => ExitCode::from(3),
        _ => ExitCode::from(2),
    }
}
