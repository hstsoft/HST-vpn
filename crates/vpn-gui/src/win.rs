//! Win32 bits the window needs: one instance, state colored icons, background brush, registry reads,
//! error box.

use std::sync::Mutex;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, GetLastError, HWND};
use windows_sys::Win32::Graphics::Gdi::{CreateSolidBrush, DeleteObject, HGDIOBJ};
use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_BINARY, RRF_RT_REG_DWORD, RegGetValueW};
use windows_sys::Win32::System::Threading::{
    CreateMutexW, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateIconFromResourceEx, DestroyIcon, FindWindowW, GCLP_HBRBACKGROUND, GetSystemMetrics, GetWindowThreadProcessId,
    HICON, ICON_BIG, ICON_SMALL, IsIconic, LR_DEFAULTCOLOR, MB_ICONERROR, MB_OK, MB_SETFOREGROUND, MessageBoxW,
    SM_CXICON, SM_CXSMICON, SW_RESTORE, SendMessageW, SetClassLongPtrW, SetForegroundWindow, ShowWindow, WM_SETICON,
};

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// true if another vpn-gui runs in this session, its window is brought to the front
pub fn focus_existing(title: &str) -> bool {
    let name = wide("Local\\HST-vpn-gui");
    let mutex = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if unsafe { GetLastError() } != ERROR_ALREADY_EXISTS {
        // held until the process ends
        return false;
    }
    unsafe { CloseHandle(mutex) };
    let t = wide(title);
    let hwnd = unsafe { FindWindowW(std::ptr::null(), t.as_ptr()) };
    if !hwnd.is_null() && is_vpn_gui(hwnd) {
        unsafe {
            if IsIconic(hwnd) != 0 {
                ShowWindow(hwnd, SW_RESTORE);
            }
            SetForegroundWindow(hwnd);
        }
    }
    true
}

/// a window titled like ours could belong to another program
fn is_vpn_gui(hwnd: HWND) -> bool {
    let mut pid = 0u32;
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return false;
    }
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
    unsafe { CloseHandle(h) };
    ok != 0 && String::from_utf16_lossy(&buf[..len as usize]).to_lowercase().ends_with("\\vpn-gui.exe")
}

/// icons we created and must free when replaced (as isize, HICON is a pointer)
static OUR_ICONS: Mutex<[isize; 2]> = Mutex::new([0, 0]);

/// title bar and taskbar icon in the given color
pub fn set_icons(hwnd: isize, color: [u8; 3]) {
    let Ok(mut ours) = OUR_ICONS.lock() else { return };
    for (slot, (kind, metric)) in [(ICON_BIG, SM_CXICON), (ICON_SMALL, SM_CXSMICON)].into_iter().enumerate() {
        let n = unsafe { GetSystemMetrics(metric) }.clamp(16, 256) as u32;
        let dib = vpn_core::icon::dib(n, color);
        let icon: HICON = unsafe {
            CreateIconFromResourceEx(
                dib.as_ptr(),
                dib.len() as u32,
                1,
                0x0003_0000,
                n as i32,
                n as i32,
                LR_DEFAULTCOLOR,
            )
        };
        if icon.is_null() {
            continue;
        }
        unsafe { SendMessageW(hwnd as HWND, WM_SETICON, kind as usize, icon as isize) };
        if ours[slot] != 0 {
            unsafe { DestroyIcon(ours[slot] as HICON) };
        }
        ours[slot] = icon as isize;
    }
}

/// What Windows paints before a frame is presented.
///  winit registers its class without a brush, that strip would be black.
pub fn set_background(hwnd: isize, [r, g, b]: [u8; 3]) {
    let brush = unsafe { CreateSolidBrush(r as u32 | (g as u32) << 8 | (b as u32) << 16) };
    if brush.is_null() {
        return;
    }
    let old = unsafe { SetClassLongPtrW(hwnd as HWND, GCLP_HBRBACKGROUND, brush as isize) };
    // winit's 0 or our previous brush
    if old != 0 {
        unsafe { DeleteObject(old as HGDIOBJ) };
    }
}

pub fn reg_dword(key: &str, name: &str) -> Option<u32> {
    let (k, n) = (wide(key), wide(name));
    let mut v = 0u32;
    let mut size = 4u32;
    let r = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            k.as_ptr(),
            n.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut v as *mut u32).cast(),
            &mut size,
        )
    };
    (r == ERROR_SUCCESS).then_some(v)
}

pub fn reg_binary(key: &str, name: &str) -> Option<Vec<u8>> {
    let (k, n) = (wide(key), wide(name));
    let mut buf = vec![0u8; 256];
    let mut size = buf.len() as u32;
    let r = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            k.as_ptr(),
            n.as_ptr(),
            RRF_RT_REG_BINARY,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    (r == ERROR_SUCCESS).then(|| {
        buf.truncate(size as usize);
        buf
    })
}

/// for errors without a usable window (no graphics adapter, a panic)
pub fn error_box(title: &str, text: &str) {
    let (t, m) = (wide(title), wide(text));
    // no owner window: without SETFOREGROUND it can open behind ours
    unsafe { MessageBoxW(std::ptr::null_mut(), m.as_ptr(), t.as_ptr(), MB_OK | MB_ICONERROR | MB_SETFOREGROUND) };
}
