//! Example Keyward `pre_token_issue` WebAssembly hook.
//!
//! ABI:
//!   - `memory`: exported linear memory
//!   - `alloc(len: i32) -> i32`: allocate buffer for UTF-8 JSON input
//!   - `handle(ptr: i32, len: i32) -> i64`: return `(out_ptr << 32) | out_len`

use std::slice;

static RESPONSE_JSON: &[u8] =
    br#"{"allow":true,"add_claims":{"tenant_tier":"enterprise","hook_source":"wasm-claim-hook"}}"#;

#[no_mangle]
pub extern "C" fn alloc(len: i32) -> i32 {
    if len <= 0 {
        return 0;
    }
    let mut buf = Vec::<u8>::with_capacity(len as usize);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr as i32
}

#[no_mangle]
pub extern "C" fn handle(ptr: i32, len: i32) -> i64 {
    // Inspect incoming JSON payload (zero external dependencies)
    let _input = if ptr > 0 && len > 0 {
        unsafe { slice::from_raw_parts(ptr as *const u8, len as usize) }
    } else {
        &[]
    };

    let out_ptr = RESPONSE_JSON.as_ptr() as u64;
    let out_len = RESPONSE_JSON.len() as u64;
    ((out_ptr << 32) | out_len) as i64
}
