// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! On Windows, puts into the program what it says of itself in its
//! properties: whose it is, what it does and which version it is. An
//! administrator who finds it running looks there, and so does an antivirus.

use std::error::Error;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=WARDEON_VERSION");
    let is = |name: &str, what: &str| std::env::var(name).is_ok_and(|v| v == what);
    // Another linker than Microsoft's, which the tests under Wine are linked
    // with, does not take such a file.
    if is("CARGO_CFG_WINDOWS", "") && is("CARGO_CFG_TARGET_ENV", "msvc") {
        let version = std::env::var("WARDEON_VERSION").or(std::env::var("CARGO_PKG_VERSION"))?;
        let at = PathBuf::from(std::env::var("OUT_DIR")?).join("version.res");
        std::fs::write(&at, resources(&version)?)?;
        println!("cargo:rustc-link-arg-bins={}", at.display());
    }
    Ok(())
}

/// A file of resources with one in it, the version.
fn resources(version: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let data = info(version)?;
    // Such a file begins with an empty one.
    let mut file = entry(0, [0, 0], 0, 0);
    file.extend(entry(data.len(), [16, 1], 0x0030, 0x0409));
    file.extend(data);
    align(&mut file);
    Ok(file)
}

/// What is before the data of a resource: how much that is, of which kind it
/// is and what it is called, both by number, and in which language.
fn entry(len: usize, [kind, name]: [u16; 2], flags: u16, language: u16) -> Vec<u8> {
    const LEN: u32 = 32;
    let mut out = u32::try_from(len).unwrap_or(0).to_le_bytes().to_vec();
    out.extend(LEN.to_le_bytes());
    for word in [0xffff, kind, 0xffff, name, 0, 0, flags, language] {
        out.extend(word.to_le_bytes());
    }
    out.extend([0; 8]);
    out
}

fn info(version: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut parts = [0_u16; 4];
    for (to, part) in parts.iter_mut().zip(version.split('.')) {
        *to = part.parse()?;
    }
    let [a, b, c, d] = parts.map(u32::from);
    let number = [a << 16 | b, c << 16 | d];
    let fixed: Vec<u8> = [
        0xfeef_04bd, // what every version begins with
        0x0001_0000,
        number[0],
        number[1],
        number[0],
        number[1],
        0x3f,
        0,
        0x0004_0004, // Windows, 32 bits and more
        1,           // a program
        0,
        0,
        0,
    ]
    .iter()
    .flat_map(|n: &u32| n.to_le_bytes())
    .collect();
    let strings = [
        ("CompanyName", "Gembit Soultan Shirazi"),
        ("FileDescription", "Wardeon agent"),
        ("FileVersion", version),
        ("InternalName", "wardeon-agent"),
        (
            "LegalCopyright",
            "Copyright (c) 2026 Gembit Soultan Shirazi",
        ),
        ("OriginalFilename", "wardeon-agent.exe"),
        ("ProductName", "Wardeon"),
        ("ProductVersion", version),
    ]
    .map(|(name, text)| node(name, &Value::Text(text), &[]));
    // English, and letters of 16 bits.
    let table = node("040904b0", &Value::None, &strings);
    let language = node("Translation", &Value::Bytes(&[0x09, 0x04, 0xb0, 0x04]), &[]);
    Ok(node(
        "VS_VERSION_INFO",
        &Value::Bytes(&fixed),
        &[
            node("StringFileInfo", &Value::None, &[table]),
            node("VarFileInfo", &Value::None, &[language]),
        ],
    ))
}

enum Value<'a> {
    None,
    Bytes(&'a [u8]),
    Text(&'a str),
}

/// One part of a version: its name, what it says, and the parts in it.
fn node(name: &str, value: &Value<'_>, parts: &[Vec<u8>]) -> Vec<u8> {
    let letters = |t: &str| -> Vec<u8> {
        let all = t.encode_utf16().chain([0]);
        all.flat_map(u16::to_le_bytes).collect()
    };
    // Text is counted in letters, and anything else in bytes.
    let (kind, count, bytes) = match value {
        Value::None => (1, 0, Vec::new()),
        Value::Bytes(b) => (0, b.len(), b.to_vec()),
        Value::Text(t) => (1, letters(t).len() / 2, letters(t)),
    };
    let mut out = vec![0; 2];
    out.extend(u16::try_from(count).unwrap_or(0).to_le_bytes());
    out.extend(u16::to_le_bytes(kind));
    out.extend(letters(name));
    align(&mut out);
    out.extend(bytes);
    for part in parts {
        align(&mut out);
        out.extend(part);
    }
    let len = u16::try_from(out.len()).unwrap_or(0).to_le_bytes();
    out.splice(..2, len);
    out
}

/// Everything begins at a multiple of 4 bytes.
fn align(out: &mut Vec<u8>) {
    out.resize(out.len().next_multiple_of(4), 0);
}
