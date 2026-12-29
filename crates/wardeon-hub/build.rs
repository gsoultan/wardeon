// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Generates the hub's Connect and gRPC services from `proto/`, with
//! kinetio-http's own parser: no protoc on the build machine.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=../../proto");
    kinetio_http_build::Builder::new()
        .include("../../proto")
        .client(false)
        .compile(&[
            "../../proto/wardeon/v1/access.proto",
            "../../proto/wardeon/v1/detection.proto",
            "../../proto/wardeon/v1/hub.proto",
            "../../proto/wardeon/v1/ingest.proto",
        ])?;
    Ok(())
}
