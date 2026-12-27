//! Native Windows system tray icon (`Shell_NotifyIconW`) with quick actions:
//! Forget PIN & Snoozes, Reload configuration, and Quit.
//!
//! Uses only `windows-sys` with zero extra runtime dependencies.

#![cfg(windows)]

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::{Arc, OnceLock};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS,
    DeleteObject,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
    DestroyMenu, DispatchMessageW, GetCursorPos, GetMessageW, HICON, ICONINFO, IDI_APPLICATION,
    LoadIconW, MF_SEPARATOR, MF_STRING, MSG, PostQuitMessage, RegisterClassW, SetForegroundWindow,
    TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON, TrackPopupMenu, WM_APP, WM_COMMAND,
    WM_DESTROY, WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSW,
};

const WM_TRAY: u32 = WM_APP + 1;
const ID_FORGET: usize = 1001;
const ID_RELOAD: usize = 1002;
const ID_QUIT: usize = 1003;

pub struct TrayCallbacks {
    pub on_forget: Arc<dyn Fn() + Send + Sync>,
    pub on_reload: Arc<dyn Fn() + Send + Sync>,
    pub on_quit: Arc<dyn Fn() + Send + Sync>,
}

static CALLBACKS: OnceLock<TrayCallbacks> = OnceLock::new();

fn wide(text: &str) -> Vec<u16> {
    OsStr::new(text)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_TRAY => {
            let event = (lparam as u32) & 0xffff;
            if event == WM_RBUTTONUP || event == WM_LBUTTONUP {
                unsafe { show_menu(hwnd) };
            }
            0
        }
        WM_COMMAND => {
            let id = wparam & 0xffff;
            if let Some(cb) = CALLBACKS.get() {
                match id {
                    ID_FORGET => (cb.on_forget)(),
                    ID_RELOAD => (cb.on_reload)(),
                    ID_QUIT => {
                        (cb.on_quit)();
                        unsafe { PostQuitMessage(0) };
                    }
                    _ => {}
                }
            }
            0
        }
        WM_DESTROY => {
            unsafe { PostQuitMessage(0) };
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

unsafe fn show_menu(hwnd: HWND) {
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        let forget = wide("Forget PIN & Snoozes");
        let reload = wide("Reload configuration");
        let quit = wide("Quit yubihelper");
        AppendMenuW(menu, MF_STRING, ID_FORGET, forget.as_ptr());
        AppendMenuW(menu, MF_STRING, ID_RELOAD, reload.as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        AppendMenuW(menu, MF_STRING, ID_QUIT, quit.as_ptr());

        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&raw mut pt);
        SetForegroundWindow(hwnd);
        TrackPopupMenu(
            menu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            0,
            hwnd,
            std::ptr::null(),
        );
        DestroyMenu(menu);
    }
}

/// Builds a 32x32 Win32 HICON from the procedural RGBA icon.
unsafe fn build_tray_icon() -> HICON {
    const SIZE: i32 = 32;
    let rgba = crate::icon::rgba(SIZE as u32);
    let mut bmi: BITMAPINFO = unsafe { std::mem::zeroed() };
    bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    bmi.bmiHeader.biWidth = SIZE;
    // Negative height selects a top-down DIB matching `icon::rgba`'s row order.
    bmi.bmiHeader.biHeight = -SIZE;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    let mut bits: *mut std::ffi::c_void = std::ptr::null_mut();
    let color_bmp = unsafe {
        CreateDIBSection(
            std::ptr::null_mut(),
            &raw const bmi,
            DIB_RGB_COLORS,
            &raw mut bits,
            std::ptr::null_mut(),
            0,
        )
    };
    if color_bmp.is_null() || bits.is_null() {
        return unsafe { LoadIconW(std::ptr::null_mut(), IDI_APPLICATION) };
    }
    // Windows 32-bit DIBs expect premultiplied BGRA.
    let dst =
        unsafe { std::slice::from_raw_parts_mut(bits.cast::<u8>(), (SIZE * SIZE * 4) as usize) };
    for (src_px, dst_px) in rgba
        .as_chunks::<4>()
        .0
        .iter()
        .zip(dst.as_chunks_mut::<4>().0.iter_mut())
    {
        let a = u16::from(src_px[3]);
        dst_px[0] = ((u16::from(src_px[2]) * a) / 255) as u8;
        dst_px[1] = ((u16::from(src_px[1]) * a) / 255) as u8;
        dst_px[2] = ((u16::from(src_px[0]) * a) / 255) as u8;
        dst_px[3] = src_px[3];
    }
    let mask_bmp = unsafe { CreateBitmap(SIZE, SIZE, 1, 1, std::ptr::null()) };
    let info = ICONINFO {
        fIcon: 1,
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: mask_bmp,
        hbmColor: color_bmp,
    };
    let hicon = unsafe { CreateIconIndirect(&raw const info) };
    unsafe {
        DeleteObject(color_bmp);
        if !mask_bmp.is_null() {
            DeleteObject(mask_bmp);
        }
    }
    if hicon.is_null() {
        unsafe { LoadIconW(std::ptr::null_mut(), IDI_APPLICATION) }
    } else {
        hicon
    }
}

/// Starts the Windows system tray icon on a dedicated Win32 message thread.
pub fn start(callbacks: TrayCallbacks) {
    if CALLBACKS.set(callbacks).is_err() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("yubihelper-tray".into())
        .spawn(|| {
            let class_name = wide("YubihelperTrayWindow");
            // SAFETY: standard Win32 hidden window + Shell_NotifyIconW lifecycle.
            unsafe {
                let hinstance = GetModuleHandleW(std::ptr::null());
                let wc = WNDCLASSW {
                    style: 0,
                    lpfnWndProc: Some(wndproc),
                    cbClsExtra: 0,
                    cbWndExtra: 0,
                    hInstance: hinstance,
                    hIcon: std::ptr::null_mut(),
                    hCursor: std::ptr::null_mut(),
                    hbrBackground: std::ptr::null_mut(),
                    lpszMenuName: std::ptr::null(),
                    lpszClassName: class_name.as_ptr(),
                };
                RegisterClassW(&raw const wc);
                let hwnd = CreateWindowExW(
                    0,
                    class_name.as_ptr(),
                    class_name.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    hinstance,
                    std::ptr::null(),
                );
                if hwnd.is_null() {
                    log::debug!("tray: failed to create window");
                    return;
                }
                let custom_icon = build_tray_icon();
                let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
                nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                nid.hWnd = hwnd;
                nid.uID = 1;
                nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
                nid.uCallbackMessage = WM_TRAY;
                nid.hIcon = custom_icon;
                let tip = wide("yubihelper SSH agent");
                let copy_len = tip.len().min(nid.szTip.len());
                nid.szTip[..copy_len].copy_from_slice(&tip[..copy_len]);
                if Shell_NotifyIconW(NIM_ADD, &raw const nid) == 0 {
                    log::debug!("tray: Shell_NotifyIconW(NIM_ADD) failed");
                    DestroyIcon(custom_icon);
                    return;
                }
                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&raw mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                    DispatchMessageW(&raw const msg);
                }
                Shell_NotifyIconW(NIM_DELETE, &raw const nid);
                DestroyIcon(custom_icon);
            }
        });
}
