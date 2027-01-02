// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Generates the hub's Connect and gRPC services from `proto/`, with
//! kinetio-http's own parser: no protoc on the build machine. Then puts the
//! console into the program, if `WARDEON_CONSOLE` names the folder it was
//! built into (`ui/dist`).

use std::error::Error;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use kinetio_http_compress::{Deflater, gzip};

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=../../proto");
    kinetio_http_build::Builder::new()
        .include("../../proto")
        .client(false)
        .compile(&[
            "../../proto/wardeon/v1/access.proto",
            "../../proto/wardeon/v1/cloud.proto",
            "../../proto/wardeon/v1/compliance.proto",
            "../../proto/wardeon/v1/configuration.proto",
            "../../proto/wardeon/v1/dashboard.proto",
            "../../proto/wardeon/v1/detection.proto",
            "../../proto/wardeon/v1/device.proto",
            "../../proto/wardeon/v1/exception.proto",
            "../../proto/wardeon/v1/hub.proto",
            "../../proto/wardeon/v1/ingest.proto",
            "../../proto/wardeon/v1/inventory.proto",
            "../../proto/wardeon/v1/notify.proto",
            "../../proto/wardeon/v1/playbook.proto",
            "../../proto/wardeon/v1/report.proto",
            "../../proto/wardeon/v1/response.proto",
            "../../proto/wardeon/v1/risk.proto",
            "../../proto/wardeon/v1/rule.proto",
            "../../proto/wardeon/v1/threat.proto",
            "../../proto/wardeon/v1/update.proto",
            "../../proto/wardeon/v1/vulnerability.proto",
        ])?;
    console()
}

/// Writes `console.rs`: a table of the console's files, each compressed
/// once here rather than for every browser.
fn console() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-env-changed=WARDEON_CONSOLE");
    let out = PathBuf::from(std::env::var("OUT_DIR")?);
    let mut table = String::from("&[\n");
    if let Some(dir) = std::env::var_os("WARDEON_CONSOLE").filter(|d| !d.is_empty()) {
        // From the workspace's folder, where cargo is run.
        let dir = Path::new("../..").join(dir).canonicalize()?;
        println!("cargo:rerun-if-changed={}", dir.display());
        let mut files = Vec::new();
        list(&dir, &mut files)?;
        files.sort();
        if !files.contains(&dir.join("index.html")) {
            return Err(format!(
                "{} has no index.html; build the console first",
                dir.display()
            )
            .into());
        }
        let mut deflater = Deflater::new();
        for (i, file) in files.iter().enumerate() {
            let name = file
                .strip_prefix(&dir)?
                .to_str()
                .ok_or("a name is not text")?;
            let raw = std::fs::read(file)?;
            let mut small = Vec::new();
            gzip(&mut deflater, &raw, &mut small);
            let zipped = small.len() < raw.len();
            let kept = out.join(format!("console-{i}"));
            std::fs::write(&kept, if zipped { &small } else { &raw })?;
            writeln!(
                table,
                "File {{ path: {:?}, kind: {:?}, bytes: include_bytes!({kept:?}), size: {}, zipped: {zipped} }},",
                format!("/{name}"),
                kind(name)?,
                raw.len(),
            )?;
        }
    }
    table.push(']');
    std::fs::write(out.join("console.rs"), table)?;
    Ok(())
}

fn list(dir: &Path, to: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            list(&path, to)?;
        } else {
            to.push(path);
        }
    }
    Ok(())
}

/// A browser is told what each file is and not to guess, so one of a kind
/// not listed here must not get in.
fn kind(name: &str) -> Result<&'static str, String> {
    Ok(match name.rsplit('.').next().unwrap_or_default() {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "woff2" => "font/woff2",
        "webmanifest" => "application/manifest+json",
        _ => return Err(format!("what is {name}? add its type to build.rs")),
    })
}
