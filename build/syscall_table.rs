//! Generates `src/syscall_table.rs`: libscap's native syscall number -> `ppm_sc_code` table
//! (`g_syscall_table` in `driver/syscall_table.c`) for each architecture libscap supports.
//!
//! libscap builds one table per architecture by compiling `driver/syscall_table.c` against
//! that architecture's syscall numbers (`driver/syscall_compat_<arch>.h`). This module does
//! the same without a C compiler, so the output is identical on every build host. It only
//! understands the shapes those two files use today (`#ifdef __NR_x` guards around one-line
//! entries, `#define __NR_x <number>`), and fails on anything else instead of guessing, so an
//! upstream format change shows up as a build error rather than a wrong table.
//!
//! Shared by `build.rs` and the generator tests (`tests/syscall_table_gen.rs`).

use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::path::Path;

/// (libscap header suffix, Rust constant name, Rust `target_arch`).
pub const ARCHES: &[(&str, &str, &str)] = &[
    ("x86_64", "X86_64", "x86_64"),
    ("aarch64", "AARCH64", "aarch64"),
    ("s390x", "S390X", "s390x"),
    ("ppc64le", "PPC64LE", "powerpc64"),
    ("riscv64", "RISCV64", "riscv64"),
    ("loongarch64", "LOONGARCH64", "loongarch64"),
];

/// One `g_syscall_table` entry: the `__NR_` name it is indexed by, the `#ifdef` guard around
/// it (if any), and its `ppm_sc_code` variant name.
#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    pub nr: String,
    pub guard: Option<String>,
    pub ppm_sc: String,
}

/// Parses the `g_syscall_table` initializer in `driver/syscall_table.c`.
pub fn parse_table(source: &str) -> Result<Vec<Entry>> {
    let start = source
        .find("g_syscall_table[SYSCALL_TABLE_SIZE] = {")
        .context("g_syscall_table initializer not found")?;
    let body = &source[start..];
    let body = &body[body.find('{').unwrap() + 1..];
    let end = body
        .find("\n};")
        .context("end of g_syscall_table not found")?;

    let mut entries = Vec::new();
    let mut guard: Option<String> = None;
    for (offset, raw) in body[..end].lines().enumerate() {
        let line = raw.trim();
        let fail =
            || format!("syscall_table.c: unexpected line in g_syscall_table (+{offset}): {raw}");
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        if let Some(name) = line.strip_prefix("#ifdef ") {
            if guard.is_some() {
                bail!("{} (nested #ifdef)", fail());
            }
            let name = name.trim();
            if !name.starts_with("__NR_") {
                bail!(fail());
            }
            guard = Some(name.to_string());
        } else if line == "#endif" {
            if guard.take().is_none() {
                bail!("{} (#endif without #ifdef)", fail());
            }
        } else if let Some(rest) = line.strip_prefix('[') {
            let (nr, rest) = rest
                .split_once(" - SYSCALL_TABLE_ID0]")
                .with_context(fail)?;
            let inner = rest
                .trim_start()
                .strip_prefix('=')
                .map(str::trim)
                .and_then(|r| r.strip_prefix('{'))
                .and_then(|r| r.split_once('}'))
                .map(|(inner, _)| inner)
                .with_context(fail)?;
            // Positional `{flags, enter_event, exit_event, PPM_SC_X}` or named
            // `{.ppm_sc = PPM_SC_X}` (syscalls libscap knows but has no events for).
            let last = inner.rsplit(',').next().unwrap_or("").trim();
            let ppm_sc = match last.split_once('=') {
                Some((field, value)) if field.trim() == ".ppm_sc" && !inner.contains(',') => {
                    value.trim()
                }
                Some(_) => bail!(fail()),
                None => last,
            };
            if !nr.starts_with("__NR_")
                || !ppm_sc.starts_with("PPM_SC_")
                || !ppm_sc[7..]
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            {
                bail!(fail());
            }
            entries.push(Entry {
                nr: nr.to_string(),
                guard: guard.clone(),
                ppm_sc: ppm_sc.to_string(),
            });
        } else {
            bail!(fail());
        }
    }
    if guard.is_some() {
        bail!("syscall_table.c: unterminated #ifdef in g_syscall_table");
    }
    Ok(entries)
}

/// Parses `driver/syscall_compat_<arch>.h` into `__NR_` name -> syscall number.
pub fn parse_compat(source: &str) -> Result<HashMap<String, u32>> {
    let mut numbers = HashMap::new();
    for raw in source.lines() {
        let line = raw.trim();
        let Some(rest) = line.strip_prefix("#define ") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let (Some(name), Some(value), None) = (parts.next(), parts.next(), parts.next()) else {
            bail!("syscall_compat header: unexpected #define: {raw}");
        };
        if !name.starts_with("__NR_") {
            bail!("syscall_compat header: unexpected #define: {raw}");
        }
        let number: u32 = value
            .parse()
            .with_context(|| format!("syscall_compat header: non-numeric #define: {raw}"))?;
        if numbers.insert(name.to_string(), number).is_some() {
            bail!("syscall_compat header: {name} defined twice");
        }
    }
    if numbers.is_empty() {
        bail!("syscall_compat header: no __NR_ defines found");
    }
    Ok(numbers)
}

/// Resolves the table for one architecture: native syscall number -> `PPM_SC_*` name.
/// Mirrors the C compile: guarded entries are kept only when the guard is defined, and an
/// unguarded entry whose `__NR_` name is undefined is an error (it would not compile).
pub fn resolve(entries: &[Entry], numbers: &HashMap<String, u32>) -> Result<BTreeMap<u32, String>> {
    let mut table = BTreeMap::new();
    for entry in entries {
        if let Some(guard) = &entry.guard
            && !numbers.contains_key(guard)
        {
            continue;
        }
        let Some(&number) = numbers.get(&entry.nr) else {
            bail!("{} is used but not defined", entry.nr);
        };
        if let Some(previous) = table.insert(number, entry.ppm_sc.clone()) {
            bail!(
                "syscall {number} ({}) maps to both {previous} and {}",
                entry.nr,
                entry.ppm_sc
            );
        }
    }
    Ok(table)
}

/// Builds the contents of `src/syscall_table.rs` from a falcosecurity/libs `driver` directory.
pub fn generate(driver_dir: &Path, libs_sha: &str) -> Result<String> {
    let table_path = driver_dir.join("syscall_table.c");
    let source = std::fs::read_to_string(&table_path)
        .with_context(|| format!("reading {}", table_path.display()))?;
    let entries = parse_table(&source)?;

    let mut out = String::new();
    writeln!(
        out,
        "// @generated by build.rs (build/syscall_table.rs). Do not edit."
    )?;
    writeln!(out, "// Source: falcosecurity/libs {libs_sha},")?;
    writeln!(
        out,
        "// driver/syscall_table.c with driver/syscall_compat_<arch>.h."
    )?;
    for (header, constant, target_arch) in ARCHES {
        let compat_path = driver_dir.join(format!("syscall_compat_{header}.h"));
        let compat = std::fs::read_to_string(&compat_path)
            .with_context(|| format!("reading {}", compat_path.display()))?;
        let table = resolve(&entries, &parse_compat(&compat)?)
            .with_context(|| format!("resolving the {header} table"))?;
        let len = table.keys().next_back().map_or(0, |max| max + 1);

        writeln!(out)?;
        writeln!(
            out,
            "/// libscap's `g_syscall_table` for {header} (`target_arch = \"{target_arch}\"`): index = native"
        )?;
        writeln!(
            out,
            "/// syscall number, value = its `ppm_sc_code`, `PPM_SC_UNKNOWN` where libscap has none."
        )?;
        writeln!(out, "pub const {constant}: [ppm_sc_code; {len}] = [")?;
        for number in 0..len {
            let name = table.get(&number).map_or("PPM_SC_UNKNOWN", String::as_str);
            writeln!(out, "    ppm_sc_code::{name}, // {number}")?;
        }
        writeln!(out, "];")?;
    }
    Ok(out)
}
