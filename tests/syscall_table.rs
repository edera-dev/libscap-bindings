//! The checked-in tables in `src/syscall_table.rs` against syscall numbers we know.

use libscap_bindings::syscall_table::{self, AARCH64, X86_64, lookup};
use libscap_bindings::types::ppm_sc_code::{self, *};
use std::collections::HashSet;

#[test]
fn x86_64_known_numbers() {
    assert_eq!(lookup(&X86_64, 0), Some(PPM_SC_READ));
    assert_eq!(lookup(&X86_64, 59), Some(PPM_SC_EXECVE));
    assert_eq!(lookup(&X86_64, 257), Some(PPM_SC_OPENAT));
    assert_eq!(lookup(&X86_64, 262), Some(PPM_SC_NEWFSTATAT));
    assert_eq!(lookup(&X86_64, 435), Some(PPM_SC_CLONE3));
    assert_eq!(lookup(&X86_64, 462), Some(PPM_SC_MSEAL));
    assert_eq!(lookup(&X86_64, 469), Some(PPM_SC_FILE_SETATTR));
}

#[test]
fn aarch64_known_numbers() {
    // arm64 uses the generic syscall numbering, not x86_64's.
    assert_eq!(lookup(&AARCH64, 56), Some(PPM_SC_OPENAT));
    assert_eq!(lookup(&AARCH64, 79), Some(PPM_SC_NEWFSTATAT));
    assert_eq!(lookup(&AARCH64, 221), Some(PPM_SC_EXECVE));
    assert_eq!(lookup(&AARCH64, 435), Some(PPM_SC_CLONE3));
    assert_eq!(lookup(&AARCH64, 462), Some(PPM_SC_MSEAL));
    // arm64 has no open(2) or fork(2).
    assert!(!AARCH64.contains(&PPM_SC_OPEN));
    assert!(!AARCH64.contains(&PPM_SC_FORK));
}

#[test]
fn unknown_and_out_of_range_numbers_are_none() {
    assert_eq!(lookup(&X86_64, u32::MAX), None);
    assert_eq!(lookup(&X86_64, X86_64.len() as u32), None);
    assert_eq!(lookup(&[ppm_sc_code::PPM_SC_UNKNOWN], 0), None);
}

// libscap's scap_ppm_sc_to_native_id relies on each code appearing at most once per table.
#[test]
fn each_code_appears_once_per_table() {
    for (name, table) in [
        ("x86_64", &syscall_table::X86_64[..]),
        ("aarch64", &syscall_table::AARCH64[..]),
        ("s390x", &syscall_table::S390X[..]),
        ("ppc64le", &syscall_table::PPC64LE[..]),
        ("riscv64", &syscall_table::RISCV64[..]),
        ("loongarch64", &syscall_table::LOONGARCH64[..]),
    ] {
        let mut seen = HashSet::new();
        for code in table.iter().filter(|c| **c != PPM_SC_UNKNOWN) {
            assert!(seen.insert(*code), "{name}: {code:?} appears twice");
        }
        assert!(seen.len() > 300, "{name}: only {} syscalls", seen.len());
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn native_is_this_architecture() {
    assert_eq!(syscall_table::native_id_to_ppm_sc(257), Some(PPM_SC_OPENAT));
}

#[cfg(target_arch = "aarch64")]
#[test]
fn native_is_this_architecture() {
    assert_eq!(syscall_table::native_id_to_ppm_sc(56), Some(PPM_SC_OPENAT));
}
