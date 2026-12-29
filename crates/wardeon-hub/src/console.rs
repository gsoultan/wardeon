// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Serves the console, which is part of the program: one thing to install,
//! and never a console of another version than its hub.
//!
//! `build.rs` puts the files in. A build without them, as in development,
//! says so on the page that would be the console.

use kinetio_http::compress::gunzip;
use kinetio_http::{Body, Method, Request, Response, StatusCode};

/// One file of the console.
struct File {
    path: &'static str,
    kind: &'static str,
    bytes: &'static [u8],
    /// Its length before it was compressed.
    size: usize,
    /// Whether `bytes` are compressed.
    zipped: bool,
}

static FILES: &[File] = include!(concat!(env!("OUT_DIR"), "/console.rs"));

/// What the browser may do with a page of ours: run our own scripts and talk
/// to this hub, and nothing else. The console shows text that attackers
/// wrote; should any of it ever get to be markup, it finds nothing to run,
/// nowhere to send what it sees, and no frame to be shown in. Styles may be
/// inline because Mantine writes them so.
const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
     img-src 'self' data:; font-src 'self'; connect-src 'self'; worker-src 'self'; \
     manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

const NONE: &str = "This hub was built without the console. Build it with\n\n    \
     cd ui && bun install && bun run build && cd ..\n    \
     WARDEON_CONSOLE=ui/dist cargo build --release -p wardeon-hub\n";

/// Whether the console is in this program.
pub fn is_built_in() -> bool {
    !FILES.is_empty()
}

/// Answers whatever is not a call.
pub async fn serve(req: Request<'_>) -> Response {
    let zip = req
        .header("accept-encoding")
        .is_some_and(|v| v.split(',').any(|e| e.trim().starts_with("gzip")));
    let read = matches!(req.method(), Method::Get | Method::Head);
    answer(FILES, read, req.path(), zip)
}

fn answer(files: &'static [File], read: bool, path: &str, zip: bool) -> Response {
    if !read {
        return Response::new(StatusCode::METHOD_NOT_ALLOWED).header("allow", "GET, HEAD");
    }
    let at = |p: &str| files.iter().find(|f| f.path == p);
    // The console's own addresses, such as /alerts/5, are all its first
    // page. A file that is not there is not: a browser would run a page as
    // a script, or keep it as one.
    let last = path.rsplit('/').next().unwrap_or_default();
    let page = !last.contains('.') && !path.starts_with("/wardeon.");
    let Some(file) = at(path).or_else(|| at("/index.html").filter(|_| page)) else {
        let missing = Response::new(StatusCode::NOT_FOUND);
        return if files.is_empty() && page {
            Response::text(NONE).status(StatusCode::NOT_FOUND)
        } else {
            missing
        };
    };
    // The names of these change with what is in them.
    let forever = file.path.starts_with("/assets/");
    let body = if !file.zipped || zip {
        Body::Static(file.bytes)
    } else {
        let mut plain = Vec::with_capacity(file.size);
        if gunzip(file.bytes, &mut plain, file.size).is_err() {
            return Response::new(StatusCode::INTERNAL_SERVER_ERROR);
        }
        Body::Owned(plain)
    };
    let mut res = Response::new(StatusCode::OK)
        .header("content-type", file.kind)
        .header("x-content-type-options", "nosniff")
        .header("vary", "accept-encoding")
        .header(
            "cache-control",
            if forever {
                "public, max-age=31536000, immutable"
            } else {
                "no-cache"
            },
        )
        .header("content-security-policy", POLICY)
        .header("referrer-policy", "no-referrer")
        .header("cross-origin-opener-policy", "same-origin")
        .body(body);
    if file.zipped && zip {
        res = res.header("content-encoding", "gzip");
    }
    res
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use kinetio_http::compress::{Deflater, gzip};

    const SCRIPT: &str = "let console = 'console console console console console console'";

    fn files() -> &'static [File] {
        let mut zipped = Vec::new();
        gzip(&mut Deflater::new(), SCRIPT.as_bytes(), &mut zipped);
        let file = |path, kind, bytes, size, zipped| File {
            path,
            kind,
            bytes,
            size,
            zipped,
        };
        Vec::leak(vec![
            file("/index.html", "text/html; charset=utf-8", b"<p>", 3, false),
            file(
                "/assets/a-1.js",
                "text/javascript; charset=utf-8",
                Vec::leak(zipped),
                SCRIPT.len(),
                true,
            ),
        ])
    }

    #[test]
    fn a_file_comes_as_what_it_is_and_an_address_of_the_console_as_its_page() {
        let files = files();
        let get = |p: &str| answer(files, true, p, true);
        let js = get("/assets/a-1.js");
        let header = |r: &Response, n: &str| r.headers().get(n).unwrap_or_default().to_owned();
        assert_eq!(
            header(&js, "content-type"),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(header(&js, "content-encoding"), "gzip");
        assert!(header(&js, "cache-control").contains("immutable"));
        assert_eq!(header(&js, "x-content-type-options"), "nosniff");
        for page in ["/", "/alerts/5", "/search", "/index.html"] {
            let r = get(page);
            assert_eq!(r.body_ref().as_bytes(), b"<p>", "{page}");
            assert_eq!(header(&r, "cache-control"), "no-cache");
            let policy = header(&r, "content-security-policy");
            assert!(policy.contains("script-src 'self';"), "{policy}");
        }
        for none in [
            "/assets/a-0.js",
            "/sw.js",
            "/wardeon.v1.HubService/Nothing",
            "/../x.y",
        ] {
            assert_eq!(get(none).status_code(), StatusCode::NOT_FOUND, "{none}");
        }
        let post = answer(files, false, "/", true);
        assert_eq!(post.status_code(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[test]
    fn a_browser_that_takes_nothing_compressed_gets_it_as_it_was() {
        let plain = answer(files(), true, "/assets/a-1.js", false);
        assert_eq!(plain.body_ref().as_bytes(), SCRIPT.as_bytes());
        assert_eq!(plain.headers().get("content-encoding"), None);
    }

    #[test]
    fn a_build_without_the_console_says_how_to_get_one() {
        let r = answer(&[], true, "/", true);
        assert_eq!(r.status_code(), StatusCode::NOT_FOUND);
        let text = String::from_utf8_lossy(r.body_ref().as_bytes()).into_owned();
        assert!(text.contains("WARDEON_CONSOLE=ui/dist"), "{text}");
    }
}
