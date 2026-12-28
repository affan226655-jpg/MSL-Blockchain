// Rust owns RocksDB handles, atomic batches and the Zstandard codec.
// C callers own byte slices until return. Values from rocksdb_get must be
// released using rocksdb_free, never the Go or Rust allocator.
use std::ffi::{c_char, c_void};
use std::{ptr, slice};
type Handle = *mut c_void;
#[link(name = "rocksdb", kind = "static")]
#[link(name = "gflags", kind = "static")]
extern "C" {
    fn rocksdb_options_create() -> Handle;
    fn rocksdb_options_destroy(p: Handle);
    fn rocksdb_options_set_create_if_missing(p: Handle, x: u8);
    fn rocksdb_options_set_paranoid_checks(p: Handle, x: u8);
    fn rocksdb_options_set_write_buffer_size(p: Handle, x: usize);
    fn rocksdb_options_set_max_background_jobs(p: Handle, x: i32);
    fn rocksdb_options_set_compression(p: Handle, x: i32);
    fn rocksdb_open(o: Handle, path: *const c_char, err: *mut Handle) -> Handle;
    fn rocksdb_close(db: Handle);
    fn rocksdb_readoptions_create() -> Handle;
    fn rocksdb_readoptions_destroy(o: Handle);
    fn rocksdb_get(
        db: Handle,
        o: Handle,
        k: *const u8,
        n: usize,
        len: *mut usize,
        err: *mut Handle,
    ) -> Handle;
    fn rocksdb_writeoptions_create() -> Handle;
    fn rocksdb_writeoptions_set_sync(o: Handle, x: u8);
    fn rocksdb_writeoptions_destroy(o: Handle);
    fn rocksdb_writebatch_create() -> Handle;
    fn rocksdb_writebatch_destroy(b: Handle);
    fn rocksdb_writebatch_put(b: Handle, k: *const u8, n: usize, v: *const u8, m: usize);
    fn rocksdb_writebatch_delete(b: Handle, k: *const u8, n: usize);
    fn rocksdb_write(db: Handle, w: Handle, b: Handle, err: *mut Handle);
    fn rocksdb_free(p: Handle);
    fn ZSTD_compress(dst: *mut u8, cap: usize, src: *const u8, n: usize, level: i32) -> usize;
    fn ZSTD_decompress(dst: *mut u8, cap: usize, src: *const u8, n: usize) -> usize;
    fn ZSTD_isError(n: usize) -> u32;
}
#[no_mangle]
pub unsafe extern "C" fn store_open(path: *const c_char, create: u8, err: *mut Handle) -> Handle {
    let o = rocksdb_options_create();
    rocksdb_options_set_create_if_missing(o, create);
    rocksdb_options_set_paranoid_checks(o, 1);
    rocksdb_options_set_write_buffer_size(o, 16 << 20);
    rocksdb_options_set_max_background_jobs(o, 2);
    // State records already contain independent Zstd frames.
    rocksdb_options_set_compression(o, 0);
    let db = rocksdb_open(o, path, err);
    rocksdb_options_destroy(o);
    db
}
#[no_mangle]
pub unsafe extern "C" fn store_close(db: Handle) {
    rocksdb_close(db)
}
#[no_mangle]
pub unsafe extern "C" fn store_free(p: Handle) {
    rocksdb_free(p)
}
#[no_mangle]
pub unsafe extern "C" fn store_read(
    db: Handle,
    k: *const u8,
    n: usize,
    len: *mut usize,
    err: *mut Handle,
) -> Handle {
    let o = rocksdb_readoptions_create();
    let p = rocksdb_get(db, o, k, n, len, err);
    rocksdb_readoptions_destroy(o);
    p
}
struct Batch(Handle);
impl Drop for Batch {
    fn drop(&mut self) {
        unsafe { rocksdb_writebatch_destroy(self.0) }
    }
}
impl Batch {
    unsafe fn put(&self, k: &[u8], v: &[u8]) {
        rocksdb_writebatch_put(self.0, k.as_ptr(), k.len(), v.as_ptr(), v.len())
    }
}
fn version(h: u64) -> [u8; 9] {
    let mut k = [b'v'; 9];
    k[1..].copy_from_slice(&h.to_be_bytes());
    k
}
unsafe fn write(db: Handle, b: Batch, err: *mut Handle) {
    let w = rocksdb_writeoptions_create();
    rocksdb_writeoptions_set_sync(w, 1);
    rocksdb_write(db, w, b.0, err);
    rocksdb_writeoptions_destroy(w)
}
#[no_mangle]
pub unsafe extern "C" fn store_commit(
    db: Handle,
    data: *const u8,
    size: usize,
    root: *const u8,
    h: u64,
    save: u8,
    err: *mut Handle,
) {
    let b = Batch(rocksdb_writebatch_create());
    let raw = slice::from_raw_parts(data, size);
    let digest = slice::from_raw_parts(root, 32);
    b.put(b"state", raw);
    b.put(b"mirror", raw);
    b.put(b"root", digest);
    b.put(b"height", &h.to_be_bytes());
    if raw.len() >= 8 {
        b.put(b"plain-size", &raw[4..8]);
        b.put(b"frame-size", &(size as u64).to_be_bytes());
    }
    if save == 1 {
        let mut v = Vec::with_capacity(32 + size);
        v.extend_from_slice(digest);
        v.extend_from_slice(raw);
        b.put(&version(h), &v);
    }
    write(db, b, err)
}
#[no_mangle]
pub unsafe extern "C" fn store_first(db: Handle) -> u64 {
    extern "C" {
        fn rocksdb_create_iterator(db: Handle, o: Handle) -> Handle;
        fn rocksdb_iter_seek(i: Handle, k: *const u8, n: usize);
        fn rocksdb_iter_valid(i: Handle) -> u8;
        fn rocksdb_iter_key(i: Handle, n: *mut usize) -> *const u8;
        fn rocksdb_iter_destroy(i: Handle);
        fn rocksdb_iter_get_error(i: Handle, err: *mut Handle);
    }
    let o = rocksdb_readoptions_create();
    let i = rocksdb_create_iterator(db, o);
    rocksdb_iter_seek(i, b"v".as_ptr(), 1);
    let mut h = 0;
    if rocksdb_iter_valid(i) != 0 {
        let mut n = 0;
        let p = rocksdb_iter_key(i, &mut n);
        if n == 9 && *p == b'v' {
            let mut v = [0; 8];
            ptr::copy_nonoverlapping(p.add(1), v.as_mut_ptr(), 8);
            h = u64::from_be_bytes(v)
        }
    }
    let mut e = ptr::null_mut();
    rocksdb_iter_get_error(i, &mut e);
    if !e.is_null() {
        rocksdb_free(e);
        h = u64::MAX
    }
    rocksdb_iter_destroy(i);
    rocksdb_readoptions_destroy(o);
    h
}
#[no_mangle]
pub unsafe extern "C" fn store_prune(db: Handle, h: u64, err: *mut Handle) {
    let b = Batch(rocksdb_writebatch_create());
    let k = version(h);
    rocksdb_writebatch_delete(b.0, k.as_ptr(), k.len());
    b.put(b"pruned", &h.to_be_bytes());
    write(db, b, err)
}
#[no_mangle]
pub unsafe extern "C" fn store_codec(
    dst: *mut u8,
    cap: usize,
    src: *const u8,
    n: usize,
    level: i32,
) -> usize {
    if cap > 140 << 20 || n > 140 << 20 || n == 0 {
        return 0;
    }
    let z = if level == 0 {
        ZSTD_decompress(dst, cap, src, n)
    } else {
        ZSTD_compress(dst, cap, src, n, level)
    };
    if ZSTD_isError(z) != 0 {
        0
    } else {
        z
    }
}
