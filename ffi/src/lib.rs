//! Minimal C ABI for `ember` (zero-knowledge E2EE family status protocol).
//!
//! All returned `char*` strings are heap-allocated NUL-terminated UTF-8 and must be freed with
//! `ember_string_free`.

#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::ffi::{CStr, CString, c_char};
use std::ptr;

use ember::{
    DEFAULT_RELAY_URL, EmberApp, EmberTransport, EncryptedEnvelope, ShareConfig, StatusBeacon,
    WatchedMember, decode_pairing_code, derive_mailbox_id, derive_push_token,
    derive_push_token_hash, encode_pairing_code, encrypt_beacon, evaluate_member,
    generate_share_credentials, relay_box_url, sanitize_title, validate_relay_url,
};

const DEFAULT_RELAY_CSTR: &[u8] = b"https://ember.tirion.tools\0";

fn cstr_to_str<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(p) }.to_str().ok()
}

fn to_c_string(s: String) -> *mut c_char {
    let clean = if s.contains('\0') {
        s.replace('\0', "\u{FFFD}")
    } else {
        s
    };
    match CString::new(clean) {
        Ok(cs) => cs.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

fn write_out(slot: *mut *mut c_char, msg: String) {
    if !slot.is_null() {
        unsafe {
            *slot = to_c_string(msg);
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ember_string_free(s: *mut c_char) {
    if !s.is_null() {
        unsafe {
            let _ = CString::from_raw(s);
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ember_default_relay_url() -> *const c_char {
    debug_assert_eq!(
        CStr::from_bytes_with_nul(DEFAULT_RELAY_CSTR)
            .unwrap()
            .to_str()
            .unwrap(),
        DEFAULT_RELAY_URL
    );
    DEFAULT_RELAY_CSTR.as_ptr().cast::<c_char>()
}

#[unsafe(no_mangle)]
pub extern "C" fn ember_sanitize_title(raw: *const c_char) -> *mut c_char {
    let Some(s) = cstr_to_str(raw) else {
        return ptr::null_mut();
    };
    to_c_string(sanitize_title(s))
}

#[unsafe(no_mangle)]
pub extern "C" fn ember_validate_relay_url(
    raw: *const c_char,
    out_error: *mut *mut c_char,
) -> *mut c_char {
    let Some(s) = cstr_to_str(raw) else {
        write_out(out_error, "null or invalid UTF-8 relay URL".to_string());
        return ptr::null_mut();
    };
    match validate_relay_url(s) {
        Ok(clean) => to_c_string(clean),
        Err(e) => {
            write_out(out_error, e);
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ember_generate_share_json(
    app: *const c_char,
    device_name: *const c_char,
    helper_name: *const c_char,
    relay_url: *const c_char,
    out_error: *mut *mut c_char,
) -> *mut c_char {
    let (Some(app_s), Some(dn), Some(hn)) = (
        cstr_to_str(app),
        cstr_to_str(device_name),
        cstr_to_str(helper_name),
    ) else {
        write_out(out_error, "null or invalid UTF-8 argument".to_string());
        return ptr::null_mut();
    };
    let app_enum = match app_s {
        "hearth" => EmberApp::Hearth,
        "graphein" => EmberApp::Graphein,
        other => {
            write_out(out_error, format!("unknown app '{other}'"));
            return ptr::null_mut();
        }
    };
    let base_url = cstr_to_str(relay_url)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_RELAY_URL)
        .to_string();
    match generate_share_credentials(app_enum, dn, hn, EmberTransport::Relay { base_url }) {
        Ok(cfg) => match serde_json::to_string(&cfg) {
            Ok(j) => to_c_string(j),
            Err(e) => {
                write_out(out_error, e.to_string());
                ptr::null_mut()
            }
        },
        Err(e) => {
            write_out(out_error, e);
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ember_encode_pairing_code(
    share_json: *const c_char,
    out_error: *mut *mut c_char,
) -> *mut c_char {
    let Some(s) = cstr_to_str(share_json) else {
        write_out(out_error, "null or invalid UTF-8 share_json".to_string());
        return ptr::null_mut();
    };
    let cfg: ShareConfig = match serde_json::from_str(s) {
        Ok(c) => c,
        Err(e) => {
            write_out(out_error, format!("invalid ShareConfig JSON: {e}"));
            return ptr::null_mut();
        }
    };
    match encode_pairing_code(&cfg) {
        Ok(code) => to_c_string(code),
        Err(e) => {
            write_out(out_error, e);
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ember_decode_pairing_code_json(
    code: *const c_char,
    out_error: *mut *mut c_char,
) -> *mut c_char {
    let Some(s) = cstr_to_str(code) else {
        write_out(out_error, "null or invalid UTF-8 pairing code".to_string());
        return ptr::null_mut();
    };
    match decode_pairing_code(s) {
        Ok(p) => {
            let v = serde_json::json!({
                "v": p.v,
                "app": p.app,
                "device_id": p.device_id,
                "device_name": p.device_name,
                "circle_key_b64": p.circle_key_b64,
                "transport": p.transport,
                "legacy_hearth_v1": p.legacy_hearth_v1,
            });
            to_c_string(v.to_string())
        }
        Err(e) => {
            write_out(out_error, e);
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ember_derive_mailbox_id(
    circle_key_b64: *const c_char,
    device_id: *const c_char,
    legacy_hearth_v1: bool,
    out_error: *mut *mut c_char,
) -> *mut c_char {
    let (Some(ck), Some(did)) = (cstr_to_str(circle_key_b64), cstr_to_str(device_id)) else {
        write_out(out_error, "null or invalid UTF-8 argument".to_string());
        return ptr::null_mut();
    };
    match derive_mailbox_id(ck, did, legacy_hearth_v1) {
        Ok(m) => to_c_string(m),
        Err(e) => {
            write_out(out_error, e);
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ember_derive_push_token(
    circle_key_b64: *const c_char,
    device_id: *const c_char,
    out_error: *mut *mut c_char,
) -> *mut c_char {
    let (Some(ck), Some(did)) = (cstr_to_str(circle_key_b64), cstr_to_str(device_id)) else {
        write_out(out_error, "null or invalid UTF-8 argument".to_string());
        return ptr::null_mut();
    };
    match derive_push_token(ck, did) {
        Ok(tok) => to_c_string(tok),
        Err(e) => {
            write_out(out_error, e);
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ember_derive_push_token_hash(
    circle_key_b64: *const c_char,
    device_id: *const c_char,
    out_error: *mut *mut c_char,
) -> *mut c_char {
    let (Some(ck), Some(did)) = (cstr_to_str(circle_key_b64), cstr_to_str(device_id)) else {
        write_out(out_error, "null or invalid UTF-8 argument".to_string());
        return ptr::null_mut();
    };
    match derive_push_token_hash(ck, did) {
        Ok(h) => to_c_string(h),
        Err(e) => {
            write_out(out_error, e);
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ember_relay_box_url(
    relay_url: *const c_char,
    mailbox_id: *const c_char,
    out_error: *mut *mut c_char,
) -> *mut c_char {
    let (Some(ru), Some(mid)) = (cstr_to_str(relay_url), cstr_to_str(mailbox_id)) else {
        write_out(out_error, "null or invalid UTF-8 argument".to_string());
        return ptr::null_mut();
    };
    let transport = EmberTransport::Relay {
        base_url: ru.to_string(),
    };
    match relay_box_url(&transport, mid) {
        Ok(u) => to_c_string(u),
        Err(e) => {
            write_out(out_error, e);
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ember_encrypt_beacon_json(
    beacon_json: *const c_char,
    circle_key_b64: *const c_char,
    legacy_hearth_v1: bool,
    out_error: *mut *mut c_char,
) -> *mut c_char {
    let (Some(bj), Some(ck)) = (cstr_to_str(beacon_json), cstr_to_str(circle_key_b64)) else {
        write_out(out_error, "null or invalid UTF-8 argument".to_string());
        return ptr::null_mut();
    };
    let beacon: StatusBeacon = match serde_json::from_str(bj) {
        Ok(b) => b,
        Err(e) => {
            write_out(out_error, format!("invalid StatusBeacon JSON: {e}"));
            return ptr::null_mut();
        }
    };
    match encrypt_beacon(&beacon, ck, legacy_hearth_v1) {
        Ok(env) => match serde_json::to_string(&env) {
            Ok(j) => to_c_string(j),
            Err(e) => {
                write_out(out_error, e.to_string());
                ptr::null_mut()
            }
        },
        Err(e) => {
            write_out(out_error, e);
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ember_evaluate_member_json(
    member_json: *const c_char,
    envelope_json_or_null: *const c_char,
    fetch_error_or_null: *const c_char,
    now_unix_secs: u64,
    out_updated_member_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> *mut c_char {
    let Some(mj) = cstr_to_str(member_json) else {
        write_out(out_error, "null or invalid UTF-8 member_json".to_string());
        return ptr::null_mut();
    };
    let mut member: WatchedMember = match serde_json::from_str(mj) {
        Ok(m) => m,
        Err(e) => {
            write_out(out_error, format!("invalid WatchedMember JSON: {e}"));
            return ptr::null_mut();
        }
    };

    let parsed_env: Option<EncryptedEnvelope>;
    let fetched = if let Some(err_s) = cstr_to_str(fetch_error_or_null) {
        Err(err_s)
    } else if let Some(ej) = cstr_to_str(envelope_json_or_null) {
        match serde_json::from_str::<EncryptedEnvelope>(ej) {
            Ok(e) => {
                parsed_env = Some(e);
                Ok(parsed_env.as_ref())
            }
            Err(e) => {
                let msg = format!("corrupted relay beacon JSON: {e}");
                let view = evaluate_member(&mut member, Err(&msg), now_unix_secs);
                if let Ok(um) = serde_json::to_string(&member) {
                    write_out(out_updated_member_json, um);
                }
                return match serde_json::to_string(&view) {
                    Ok(j) => to_c_string(j),
                    Err(se) => {
                        write_out(out_error, se.to_string());
                        ptr::null_mut()
                    }
                };
            }
        }
    } else {
        Ok(None)
    };

    let view = evaluate_member(&mut member, fetched, now_unix_secs);
    if let Ok(um) = serde_json::to_string(&member) {
        write_out(out_updated_member_json, um);
    }
    match serde_json::to_string(&view) {
        Ok(j) => to_c_string(j),
        Err(e) => {
            write_out(out_error, e.to_string());
            ptr::null_mut()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_roundtrip() {
        let app = CString::new("graphein").unwrap();
        let dn = CString::new("Mom's PC").unwrap();
        let hn = CString::new("Arun").unwrap();
        let mut err: *mut c_char = ptr::null_mut();

        let share_ptr = ember_generate_share_json(
            app.as_ptr(),
            dn.as_ptr(),
            hn.as_ptr(),
            ptr::null(),
            &mut err,
        );
        assert!(!share_ptr.is_null());
        assert!(err.is_null());

        let code_ptr = ember_encode_pairing_code(share_ptr, &mut err);
        assert!(!code_ptr.is_null());
        let code_str = unsafe { CStr::from_ptr(code_ptr) }.to_str().unwrap();
        assert!(code_str.starts_with("ember-v1:"));

        let dec_ptr = ember_decode_pairing_code_json(code_ptr, &mut err);
        assert!(!dec_ptr.is_null());

        let dec_json: serde_json::Value =
            serde_json::from_str(unsafe { CStr::from_ptr(dec_ptr) }.to_str().unwrap()).unwrap();
        let ck = CString::new(dec_json["circle_key_b64"].as_str().unwrap()).unwrap();
        let did = CString::new(dec_json["device_id"].as_str().unwrap()).unwrap();
        let pt_ptr = ember_derive_push_token(ck.as_ptr(), did.as_ptr(), &mut err);
        let ph_ptr = ember_derive_push_token_hash(ck.as_ptr(), did.as_ptr(), &mut err);
        assert!(!pt_ptr.is_null() && !ph_ptr.is_null());
        assert_eq!(
            unsafe { CStr::from_ptr(ph_ptr) }.to_str().unwrap().len(),
            64
        );

        ember_string_free(ph_ptr);
        ember_string_free(pt_ptr);
        ember_string_free(dec_ptr);
        ember_string_free(code_ptr);
        ember_string_free(share_ptr);
    }
}
