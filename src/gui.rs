use std::{
    ffi::c_void,
    io::Write,
    os::windows::process::CommandExt,
    process::{Command, Stdio},
    ptr,
    sync::mpsc::{self, Receiver, TryRecvError},
};

use crate::Result;

type Hwnd = *mut c_void;
type DialogProc = unsafe extern "system" fn(Hwnd, u32, usize, isize) -> isize;

#[link(name = "user32")]
unsafe extern "system" {
    fn DialogBoxParamW(
        instance: Hwnd,
        template: *const u16,
        parent: Hwnd,
        proc: DialogProc,
        param: isize,
    ) -> isize;
    fn SetWindowLongPtrW(window: Hwnd, index: i32, value: isize) -> isize;
    fn GetWindowLongPtrW(window: Hwnd, index: i32) -> isize;
    fn SetDlgItemTextW(window: Hwnd, id: i32, text: *const u16) -> i32;
    fn GetDlgItem(window: Hwnd, id: i32) -> Hwnd;
    fn EnableWindow(window: Hwnd, enable: i32) -> i32;
    fn EndDialog(window: Hwnd, result: isize) -> i32;
    fn SetTimer(window: Hwnd, id: usize, interval: u32, proc: *const c_void) -> usize;
    fn MessageBoxW(window: Hwnd, text: *const u16, caption: *const u16, flags: u32) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> Hwnd;
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    fn CreateMutexW(attributes: *const c_void, owner: i32, name: *const u16) -> Hwnd;
    fn CloseHandle(handle: Hwnd) -> i32;
}

#[derive(Clone, Copy, PartialEq)]
enum DiskState {
    Candidate,
    Patched,
    Unknown,
}

struct Completed {
    disk: DiskState,
    message: String,
}

struct Ui {
    job: Option<Receiver<Completed>>,
    disk: DiskState,
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn text(window: Hwnd, id: i32, value: &str) {
    unsafe {
        SetDlgItemTextW(window, id, wide(value).as_ptr());
    }
}

pub fn error(message: &str) {
    unsafe {
        MessageBoxW(
            ptr::null_mut(),
            wide(message).as_ptr(),
            wide("Puncfix").as_ptr(),
            0x10,
        );
    }
}

fn system_directory() -> Result<std::path::PathBuf> {
    let mut buffer = [0u16; 32768];
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if length == 0 || length >= buffer.len() {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(String::from_utf16(&buffer[..length])?.into())
}

fn disk_state(log: &str) -> DiskState {
    if log.lines().any(|line| line == "State: patched") {
        DiskState::Patched
    } else if log.lines().any(|line| line == "State: candidate") {
        DiskState::Candidate
    } else {
        DiskState::Unknown
    }
}

fn execute(action: &str) -> Result<String> {
    let executable = std::env::current_exe()?;
    let powershell = system_directory()?.join("WindowsPowerShell/v1.0/powershell.exe");
    let mut child = Command::new(powershell)
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
            "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding; & ([scriptblock]::Create([Console]::In.ReadToEnd())) -Action $env:PUNCFIX_ACTION -ToolPath $env:PUNCFIX_EXE"])
        .env("PUNCFIX_ACTION", action)
        .env("PUNCFIX_EXE", executable)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .creation_flags(0x08000000)
        .spawn()?;
    let write_result = child
        .stdin
        .take()
        .ok_or("Missing child stdin")?
        .write_all(include_bytes!("../manage.ps1"));
    let output = child.wait_with_output()?;
    write_result?;
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !output.status.success() {
        return Err(log.into());
    }
    Ok(log)
}

fn update_buttons(window: Hwnd, ui: &Ui) {
    for (id, allowed) in [
        (1010, ui.disk == DiskState::Candidate),
        (1011, ui.disk == DiskState::Patched),
        (1012, true),
    ] {
        unsafe {
            EnableWindow(
                GetDlgItem(window, id),
                i32::from(ui.job.is_none() && allowed),
            );
        }
    }
}

fn start(window: Hwnd, ui: &mut Ui, action: &'static str) {
    if ui.job.is_some() {
        return;
    }
    text(
        window,
        110,
        if action == "status" {
            "正在检查系统文件…"
        } else {
            "正在处理，请勿关闭窗口或关机…"
        },
    );
    let (sender, receiver) = mpsc::channel();
    ui.job = Some(receiver);
    update_buttons(window, ui);
    std::thread::spawn(move || {
        let result = execute(action);
        let status = if action == "status" {
            result.as_ref().ok().cloned()
        } else {
            execute("status").ok()
        };
        let message = match result {
            Ok(log) => {
                let title = match action {
                    "install" => "部署完成。请手动重启 Windows，使补丁生效。",
                    "restore" => "卸载完成，已恢复原版。请手动重启 Windows。",
                    _ => "已检查磁盘文件。打开工具不会自动部署。",
                };
                format!("{title}\r\n\r\n{log}")
            }
            Err(error) => {
                format!("操作未完成，请查看详情。未确认成功前请勿删除备份。\r\n\r\n{error}")
            }
        };
        let _ = sender.send(Completed {
            disk: status
                .as_deref()
                .map(disk_state)
                .unwrap_or(DiskState::Unknown),
            message,
        });
    });
}

unsafe extern "system" fn procedure(
    window: Hwnd,
    message: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    if message == 0x110 {
        unsafe {
            SetWindowLongPtrW(window, 16, lparam);
        }
        if unsafe { SetTimer(window, 1, 150, ptr::null()) } == 0 {
            unsafe {
                EndDialog(window, -1);
            }
            return 1;
        }
        // The Ui lives on run()'s stack until DialogBoxParamW returns.
        let ui = unsafe { &mut *(lparam as *mut Ui) };
        if let Ok(exe) = std::env::current_exe() {
            text(
                window,
                111,
                &format!(
                    "备份位置：{}",
                    exe.with_file_name("puncfix-backup").display()
                ),
            );
        }
        start(window, ui, "status");
        return 1;
    }
    let pointer = unsafe { GetWindowLongPtrW(window, 16) } as *mut Ui;
    if pointer.is_null() {
        return 0;
    }
    let ui = unsafe { &mut *pointer };
    match message {
        0x113 => {
            let result = ui.job.as_ref().map(|receiver| receiver.try_recv());
            let completed = match result {
                Some(Ok(done)) => Some(done),
                Some(Err(TryRecvError::Disconnected)) => Some(Completed {
                    disk: DiskState::Unknown,
                    message: "工作线程意外退出。请保留备份，重新打开工具检查状态。".into(),
                }),
                _ => None,
            };
            if let Some(done) = completed {
                ui.job = None;
                ui.disk = done.disk;
                text(
                    window,
                    110,
                    match ui.disk {
                        DiskState::Candidate => "当前状态：未部署，部署时验证符号与代码结构",
                        DiskState::Patched => "当前状态：已部署（磁盘文件已打补丁）",
                        DiskState::Unknown => "当前状态：文件或备份无法验证，已禁用修改",
                    },
                );
                text(
                    window,
                    112,
                    &done.message.replace('\r', "").replace('\n', "\r\n"),
                );
                update_buttons(window, ui);
            }
            1
        }
        0x111 => {
            match wparam & 0xffff {
                1010 => start(window, ui, "install"),
                1011 => start(window, ui, "restore"),
                1012 => start(window, ui, "status"),
                2 if ui.job.is_none() => unsafe {
                    EndDialog(window, 0);
                },
                _ => {}
            }
            1
        }
        0x10 => {
            if ui.job.is_none() {
                unsafe {
                    EndDialog(window, 0);
                }
            }
            1
        }
        _ => 0,
    }
}

pub fn run() -> Result<()> {
    let mutex =
        unsafe { CreateMutexW(ptr::null(), 0, wide("Local\\PuncfixDiskInstaller").as_ptr()) };
    let last_error = std::io::Error::last_os_error();
    if mutex.is_null() {
        return Err(last_error.into());
    }
    if last_error.raw_os_error() == Some(183) {
        unsafe {
            CloseHandle(mutex);
        }
        return Err("Puncfix 已经打开，请使用现有窗口。".into());
    }
    let mut ui = Ui {
        job: None,
        disk: DiskState::Unknown,
    };
    let result = unsafe {
        DialogBoxParamW(
            GetModuleHandleW(ptr::null()),
            101usize as *const u16,
            ptr::null_mut(),
            procedure,
            (&mut ui as *mut Ui) as isize,
        )
    };
    let dialog_error = std::io::Error::last_os_error();
    unsafe {
        CloseHandle(mutex);
    }
    if result == -1 {
        return Err(dialog_error.into());
    }
    Ok(())
}
