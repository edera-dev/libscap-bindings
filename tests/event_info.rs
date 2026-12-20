//! `ppm_event_category` and `ppm_event_flags` are C bit sets, generated as bitfield newtypes.
#![cfg(feature = "full_bindings")]

use libscap_bindings::bindings::{ppm_event_category, scap_get_event_info_table};
use libscap_bindings::types::{ppm_event_code, ppm_event_flags};

// libscap's event table stores category and flags as C bit sets (e.g. `EC_FILE | EC_SYSCALL`).
// Read through the generated types, a combined value must come back intact, not as an invalid
// enum variant.
#[test]
fn event_info_category_and_flags_are_bit_sets() {
    let table = unsafe { scap_get_event_info_table() };
    let openat = unsafe { &*table.add(ppm_event_code::PPME_SYSCALL_OPENAT_2_X as usize) };

    assert_eq!(
        openat.category,
        ppm_event_category::EC_FILE | ppm_event_category::EC_SYSCALL
    );
    assert_eq!(
        (openat.category & ppm_event_category::EC_SYSCALL).0,
        ppm_event_category::EC_SYSCALL.0
    );
    assert_ne!((openat.flags & ppm_event_flags::EF_CREATES_FD).0, 0);
}

#[test]
fn bit_set_types_are_u32_sized() {
    assert_eq!(size_of::<ppm_event_category>(), 4);
    assert_eq!(size_of::<ppm_event_flags>(), 4);
}
