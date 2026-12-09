//! Interface WebAssembly brute (sans wasm-bindgen) utilisée par
//! `server/console/session.js`.
//!
//! Les octets passent par la mémoire linéaire : JavaScript réserve un tampon
//! avec [`cm_alloc`], y copie l'entrée, appelle la fonction puis libère le
//! tampon avec [`cm_free`]. Chaque appel range son résultat dans un tampon
//! unique ([`cm_result_ptr`]) et rend sa longueur, ou `-(longueur + 1)` en
//! cas d'erreur (le tampon contient alors le message, UTF-8).
//!
//! Format d'un lot (tout en petit-boutiste) :
//! `u32 n` + n octets à envoyer, `u32 k` événements, chacun
//! `u32 j` + JSON, `u32 d` + données binaires.
//!
//! Le hasard (clés, éphémères Noise) vient de `crypto.getRandomValues`, que
//! JavaScript fournit par l'import `env.creamote_random`.
#![allow(unsafe_code)]

use std::cell::RefCell;

use crate::{Error, Output, Viewer};

#[link(wasm_import_module = "env")]
unsafe extern "C" {
    /// Remplit `len` octets à `ptr` avec `crypto.getRandomValues`.
    fn creamote_random(ptr: *mut u8, len: usize);
}

fn random(buf: &mut [u8]) {
    // getRandomValues refuse plus de 65 536 octets par appel.
    for chunk in buf.chunks_mut(65_536) {
        // SAFETY : tampon valide et inscriptible pendant l'appel.
        unsafe { creamote_random(chunk.as_mut_ptr(), chunk.len()) };
    }
}

fn random02(buf: &mut [u8]) -> Result<(), getrandom02::Error> {
    random(buf);
    Ok(())
}
getrandom02::register_custom_getrandom!(random02);

/// Backend « custom » de getrandom 0.3 (`--cfg getrandom_backend="custom"`).
///
/// # Safety
/// `dest` doit désigner `len` octets inscriptibles.
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), getrandom03::Error> {
    // SAFETY : garanti par l'appelant (getrandom).
    let buf = unsafe { std::slice::from_raw_parts_mut(dest, len) };
    random(buf);
    Ok(())
}

thread_local! {
    static RESULT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn put(bytes: Vec<u8>) -> i32 {
    let n = bytes.len() as i32;
    RESULT.with(|r| *r.borrow_mut() = bytes);
    n
}

fn fail(e: Error) -> i32 {
    -put(e.to_string().into_bytes()) - 1
}

fn batch(out: Output) -> Vec<u8> {
    let mut b = Vec::with_capacity(out.send.len() + 64);
    b.extend_from_slice(&(out.send.len() as u32).to_le_bytes());
    b.extend_from_slice(&out.send);
    b.extend_from_slice(&(out.events.len() as u32).to_le_bytes());
    for ev in out.events {
        let j = ev.json.to_string();
        b.extend_from_slice(&(j.len() as u32).to_le_bytes());
        b.extend_from_slice(j.as_bytes());
        b.extend_from_slice(&(ev.data.len() as u32).to_le_bytes());
        b.extend_from_slice(&ev.data);
    }
    b
}

fn result(r: Result<Output, Error>) -> i32 {
    match r {
        Ok(out) => put(batch(out)),
        Err(e) => fail(e),
    }
}

/// # Safety
/// `ptr` doit désigner `len` octets lisibles (ou `len` nul).
unsafe fn input<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        &[]
    } else {
        // SAFETY : garanti par l'appelant.
        unsafe { std::slice::from_raw_parts(ptr, len) }
    }
}

/// # Safety
/// `v` doit venir de [`cm_viewer_new`] et ne pas avoir été libéré.
unsafe fn viewer<'a>(v: *mut Viewer) -> &'a mut Viewer {
    // SAFETY : garanti par l'appelant.
    unsafe { &mut *v }
}

#[unsafe(no_mangle)]
pub extern "C" fn cm_alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len.max(1));
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

/// # Safety
/// `ptr` et `len` doivent venir d'un même appel à [`cm_alloc`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cm_free(ptr: *mut u8, len: usize) {
    // SAFETY : tampon réservé par cm_alloc avec cette capacité.
    drop(unsafe { Vec::from_raw_parts(ptr, 0, len.max(1)) });
}

#[unsafe(no_mangle)]
pub extern "C" fn cm_result_ptr() -> *const u8 {
    RESULT.with(|r| r.borrow().as_ptr())
}

#[unsafe(no_mangle)]
pub extern "C" fn cm_viewer_new() -> *mut Viewer {
    Box::into_raw(Box::new(Viewer::new()))
}

/// # Safety
/// `v` doit venir de [`cm_viewer_new`] ; il n'est plus utilisable ensuite.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cm_viewer_free(v: *mut Viewer) {
    if !v.is_null() {
        // SAFETY : garanti par l'appelant.
        drop(unsafe { Box::from_raw(v) });
    }
}

/// Identité publique (JSON).
///
/// # Safety
/// Voir [`viewer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cm_identity(v: *mut Viewer) -> i32 {
    // SAFETY : garanti par l'appelant.
    let v = unsafe { viewer(v) };
    put(v.identity().to_string().into_bytes())
}

/// # Safety
/// Voir [`viewer`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cm_start(v: *mut Viewer) -> i32 {
    // SAFETY : garanti par l'appelant.
    result(unsafe { viewer(v) }.start())
}

/// # Safety
/// Voir [`viewer`] et [`input`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cm_receive(v: *mut Viewer, ptr: *const u8, len: usize) -> i32 {
    // SAFETY : garanti par l'appelant.
    let (v, bytes) = unsafe { (viewer(v), input(ptr, len)) };
    result(v.receive(bytes))
}

/// # Safety
/// Voir [`viewer`] et [`input`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cm_command(
    v: *mut Viewer,
    json_ptr: *const u8,
    json_len: usize,
    data_ptr: *const u8,
    data_len: usize,
) -> i32 {
    // SAFETY : garanti par l'appelant.
    let (v, json, data) = unsafe {
        (
            viewer(v),
            input(json_ptr, json_len),
            input(data_ptr, data_len),
        )
    };
    let Ok(json) = std::str::from_utf8(json) else {
        return fail(Error::Command("JSON invalide".into()));
    };
    result(v.command(json, data.to_vec()))
}
