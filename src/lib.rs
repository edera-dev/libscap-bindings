// Suck in the autogen bindings as `libscap` module
#![allow(non_upper_case_globals)]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]
#![allow(improper_ctypes)]
#![allow(dead_code)]
#![allow(unnecessary_transmutes)]
#![allow(unused_imports)]
#![allow(clippy::upper_case_acronyms)]
#![allow(clippy::missing_safety_doc)]

#[cfg(feature = "full_bindings")]
pub mod bindings {
    use strum_macros::{Display, EnumIter, FromRepr};
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

pub mod types {
    use strum_macros::{Display, EnumIter, FromRepr};
    include!(concat!("enums.rs"));
}

pub mod consts {
    include!(concat!("consts.rs"));
}

/// libscap's native syscall number -> `ppm_sc_code` table (`g_syscall_table`), one per
/// architecture. Falco indexes its interesting-syscalls map (`interesting_syscalls_table_64bit`)
/// by native syscall number, so use these to turn those numbers into `ppm_sc_code`s exactly
/// as libscap does (`scap_native_id_to_ppm_sc`).
pub mod syscall_table {
    use super::types::ppm_sc_code;
    include!(concat!("syscall_table.rs"));

    /// The table for the architecture this crate is compiled for (empty if libscap has none).
    #[cfg(target_arch = "x86_64")]
    pub const NATIVE: &[ppm_sc_code] = &X86_64;
    #[cfg(target_arch = "aarch64")]
    pub const NATIVE: &[ppm_sc_code] = &AARCH64;
    #[cfg(target_arch = "s390x")]
    pub const NATIVE: &[ppm_sc_code] = &S390X;
    #[cfg(target_arch = "powerpc64")]
    pub const NATIVE: &[ppm_sc_code] = &PPC64LE;
    #[cfg(target_arch = "riscv64")]
    pub const NATIVE: &[ppm_sc_code] = &RISCV64;
    #[cfg(target_arch = "loongarch64")]
    pub const NATIVE: &[ppm_sc_code] = &LOONGARCH64;
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "s390x",
        target_arch = "powerpc64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    )))]
    pub const NATIVE: &[ppm_sc_code] = &[];

    /// The `ppm_sc_code` for a native syscall number on this architecture, or `None` where
    /// libscap has none (libscap's `scap_native_id_to_ppm_sc` returns `PPM_SC_UNKNOWN`).
    pub fn native_id_to_ppm_sc(native_id: u32) -> Option<ppm_sc_code> {
        lookup(NATIVE, native_id)
    }

    /// Like [`native_id_to_ppm_sc`], for a given architecture's table.
    pub fn lookup(table: &[ppm_sc_code], native_id: u32) -> Option<ppm_sc_code> {
        match table.get(native_id as usize) {
            None | Some(ppm_sc_code::PPM_SC_UNKNOWN) => None,
            Some(code) => Some(*code),
        }
    }
}
