//! The generator in `build/syscall_table.rs`, on small inputs shaped like libscap's files.

#[path = "../build/syscall_table.rs"]
#[allow(dead_code)]
mod syscall_table;

use syscall_table::{Entry, parse_compat, parse_table, resolve};

const TABLE: &str = "
const struct syscall_evt_pair g_syscall_table[SYSCALL_TABLE_SIZE] = {
#ifdef __NR_open
	[__NR_open - SYSCALL_TABLE_ID0] =  {UF_USED | UF_NEVER_DROP, PPME_SYSCALL_OPEN_E, PPME_SYSCALL_OPEN_X, PPM_SC_OPEN},
#endif
	[__NR_openat - SYSCALL_TABLE_ID0] = {UF_USED, PPME_A_E, PPME_A_X, PPM_SC_OPENAT},
	// a comment
	[__NR_mseal - SYSCALL_TABLE_ID0] = {.ppm_sc = PPM_SC_MSEAL},
	[__NR_getcwd - SYSCALL_TABLE_ID0] = { .ppm_sc= PPM_SC_GETCWD },
};
";

fn compat(defines: &[(&str, u32)]) -> std::collections::HashMap<String, u32> {
    let text: String = defines
        .iter()
        .map(|(n, v)| format!("#ifndef {n}\n#define {n} {v}\n#endif\n"))
        .collect();
    parse_compat(&format!("#pragma once\n{text}")).unwrap()
}

#[test]
fn parses_positional_and_named_entries() {
    let entries = parse_table(TABLE).unwrap();
    assert_eq!(
        entries,
        [
            ("__NR_open", Some("__NR_open"), "PPM_SC_OPEN"),
            ("__NR_openat", None, "PPM_SC_OPENAT"),
            ("__NR_mseal", None, "PPM_SC_MSEAL"),
            ("__NR_getcwd", None, "PPM_SC_GETCWD"),
        ]
        .map(|(nr, guard, ppm_sc)| Entry {
            nr: nr.into(),
            guard: guard.map(Into::into),
            ppm_sc: ppm_sc.into(),
        })
    );
}

#[test]
fn guarded_entries_follow_the_architecture() {
    let entries = parse_table(TABLE).unwrap();
    let x86 = resolve(
        &entries,
        &compat(&[
            ("__NR_open", 2),
            ("__NR_openat", 257),
            ("__NR_mseal", 462),
            ("__NR_getcwd", 79),
        ]),
    )
    .unwrap();
    assert_eq!(x86.get(&2).map(String::as_str), Some("PPM_SC_OPEN"));
    assert_eq!(x86.get(&257).map(String::as_str), Some("PPM_SC_OPENAT"));

    // No __NR_open (like arm64): the guarded entry is left out.
    let arm = resolve(
        &entries,
        &compat(&[
            ("__NR_openat", 56),
            ("__NR_mseal", 462),
            ("__NR_getcwd", 17),
        ]),
    )
    .unwrap();
    assert_eq!(arm.len(), 3);
    assert_eq!(arm.get(&56).map(String::as_str), Some("PPM_SC_OPENAT"));
}

#[test]
fn rejects_what_it_does_not_understand() {
    let unknown_line = TABLE.replace("// a comment", "#if defined(__x86_64__)");
    assert!(parse_table(&unknown_line).is_err());

    let other_field = TABLE.replace(".ppm_sc = PPM_SC_MSEAL", ".flags = UF_USED");
    assert!(parse_table(&other_field).is_err());

    assert!(parse_compat("#define __NR_open __NR_openat\n").is_err());
    assert!(parse_compat("#define __NR_open 2\n#define __NR_open 3\n").is_err());

    // An unguarded entry needs its number, as the C compile would.
    let entries = parse_table(TABLE).unwrap();
    assert!(
        resolve(
            &entries,
            &compat(&[("__NR_openat", 56), ("__NR_mseal", 462)])
        )
        .is_err()
    );

    // Two names with the same number would silently overwrite each other in C.
    assert!(
        resolve(
            &entries,
            &compat(&[("__NR_openat", 1), ("__NR_mseal", 1), ("__NR_getcwd", 2)])
        )
        .is_err()
    );
}
