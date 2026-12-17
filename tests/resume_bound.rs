//! No count off the wire may size an allocation larger than the bytes that
//! arrived (posthouse#27).
//!
//! `RESUME` and `RESUMED` share one payload layout, and its entry count used to
//! reach `Vec::with_capacity` before the payload had shown it could hold that
//! many entries. A count of `0xffff_ffff` in five bytes therefore asked for
//! 68,719,476,720 bytes at sixteen bytes an entry — and the failure of an
//! allocation that size is not an error Rust can return, so the process aborted.
//!
//! This binary holds one test and nothing else runs in it, so the counting
//! allocator below measures this call precisely.

use std::alloc::{GlobalAlloc, Layout, System};
use std::mem::size_of;
use std::sync::atomic::{AtomicU64, Ordering};

use wtp::wire::resume::{self, StreamState};

static PEAK: AtomicU64 = AtomicU64::new(0);
static TOTAL: AtomicU64 = AtomicU64::new(0);

struct Probe;

impl Probe {
    fn reset() {
        PEAK.store(0, Ordering::SeqCst);
        TOTAL.store(0, Ordering::SeqCst);
    }

    fn record(size: usize) {
        PEAK.fetch_max(size as u64, Ordering::SeqCst);
        TOTAL.fetch_add(size as u64, Ordering::SeqCst);
    }

    fn peak() -> u64 {
        PEAK.load(Ordering::SeqCst)
    }

    fn total() -> u64 {
        TOTAL.load(Ordering::SeqCst)
    }
}

unsafe impl GlobalAlloc for Probe {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        Probe::record(layout.size());
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        Probe::record(layout.size());
        System.alloc_zeroed(layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        Probe::record(new_size);
        System.realloc(ptr, layout, new_size)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static ALLOC: Probe = Probe;

/// posthouse#27's frame, nine bytes, and the arithmetic the abort came from.
#[test]
fn a_resume_count_is_bounded_by_the_bytes_that_arrived() {
    // The payload of `0f 00 00 05 ff ff ff ff 0f`: a count of 0xffff_ffff and no
    // entries behind it.
    let payload = [0xffu8, 0xff, 0xff, 0xff, 0x0f];
    let count = 0xffff_ffffu64;

    assert_eq!(
        count * size_of::<StreamState>() as u64,
        68_719_476_720,
        "one entry is sixteen bytes: this is the reservation the trailer of that \
         frame used to ask for"
    );

    // The largest allocation a nine-byte frame can justify: one entry per byte
    // that arrived, which is 144 bytes. Anything the count alone can raise is a
    // reservation the payload has not paid for.
    let payable = payload.len() * size_of::<StreamState>();

    Probe::reset();
    let refused = resume::decode(&payload);
    let peak = Probe::peak();
    let total = Probe::total();

    assert!(
        refused.is_err(),
        "a count the payload cannot hold is a protocol error, not a table"
    );
    assert!(
        peak <= payable as u64,
        "the allocator was asked for {peak} bytes for a {}-byte payload with a \
         claimed count of {count}; the most it can justify is {payable} \
         ({total} bytes allocated in all)",
        payload.len()
    );
    eprintln!(
        "bounded: peak allocation {peak} B, {total} B in all, for a {}-byte \
         payload claiming {count} entries ({payable} B payable)",
        payload.len()
    );
}
