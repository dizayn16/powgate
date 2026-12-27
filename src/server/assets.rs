//! The static files of the challenge page (PROTOCOL.md §7.2), embedded in the binary.

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, ETAG, IF_NONE_MATCH, X_CONTENT_TYPE_OPTIONS};
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode};
use sha2::{Digest as _, Sha256};

use super::body::ResBody;
use super::respond;
use crate::clientip::trim_sp_htab;

const JS: &str = "text/javascript; charset=utf-8";
const CSS: &str = "text/css; charset=utf-8";
const SVG: &str = "image/svg+xml";

/// `(path, content type, content)` of every asset.
const FILES: [(&str, &str, &[u8]); 5] = [
    (
        "/.powgate/challenge.js",
        JS,
        include_bytes!("../../assets/challenge.js"),
    ),
    (
        "/.powgate/worker.js",
        JS,
        include_bytes!("../../assets/worker.js"),
    ),
    (
        "/.powgate/sha256.js",
        JS,
        include_bytes!("../../assets/sha256.js"),
    ),
    (
        "/.powgate/challenge.css",
        CSS,
        include_bytes!("../../assets/challenge.css"),
    ),
    (
        "/.powgate/favicon.svg",
        SVG,
        include_bytes!("../../assets/favicon.svg"),
    ),
];

/// One embedded file.
#[derive(Debug)]
pub(crate) struct Asset {
    path: &'static str,
    content_type: &'static str,
    content: &'static [u8],
    /// `"<first 8 bytes of SHA-256(content) in lowercase hex>"`, quotes included.
    etag: HeaderValue,
}

/// Every embedded file, with its entity tag computed once at startup.
#[derive(Debug)]
pub(crate) struct Assets {
    files: Vec<Asset>,
}

impl Assets {
    pub(crate) fn new() -> anyhow::Result<Assets> {
        let files = FILES
            .iter()
            .map(|&(path, content_type, content)| {
                Ok(Asset {
                    path,
                    content_type,
                    content,
                    etag: HeaderValue::try_from(entity_tag(content))?,
                })
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Assets { files })
    }

    /// The asset served at `path` (exact match; the query is not part of `path`).
    pub(crate) fn get(&self, path: &str) -> Option<&Asset> {
        self.files.iter().find(|asset| asset.path == path)
    }
}

impl Asset {
    /// Where it is served.
    pub(crate) fn path(&self) -> &'static str {
        self.path
    }
}

/// `"` + 16 lowercase hex digits (the first 8 bytes of SHA-256) + `"`.
fn entity_tag(content: &[u8]) -> String {
    let digest = Sha256::digest(content);
    let mut tag = String::with_capacity(18);
    tag.push('"');
    for byte in digest.iter().take(8) {
        for nibble in [byte >> 4, byte & 0x0f] {
            // A nibble is below 16, so it always has a (lowercase) hex digit.
            tag.push(char::from_digit(u32::from(nibble), 16).unwrap_or('0'));
        }
    }
    tag.push('"');
    tag
}

/// Serves `asset`: `200` with the file, `304` if `If-None-Match` matches, or `405`
/// for methods other than GET and HEAD. (hyper sends no body for HEAD.)
pub(crate) fn serve(asset: &Asset, method: &Method, headers: &HeaderMap) -> Response<ResBody> {
    if method != Method::GET && method != Method::HEAD {
        return respond::method_not_allowed("GET, HEAD");
    }
    let not_modified = if_none_match(headers, asset.etag.as_bytes());
    let mut response = if not_modified {
        let mut response = Response::new(ResBody::empty());
        *response.status_mut() = StatusCode::NOT_MODIFIED;
        response
    } else {
        let mut response = Response::new(ResBody::full(Bytes::from_static(asset.content)));
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(asset.content_type));
        response
    };
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert(ETAG, asset.etag.clone());
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}

/// Whether some `If-None-Match` element is `*` or the entity tag `etag` (weak
/// comparison, RFC 9110 §13.1.2, so `W/"…"` matches too).
fn if_none_match(headers: &HeaderMap, etag: &[u8]) -> bool {
    headers
        .get_all(IF_NONE_MATCH)
        .iter()
        .flat_map(|line| line.as_bytes().split(|&b| b == b','))
        .map(trim_sp_htab)
        .any(|tag| tag == b"*" || tag == etag || tag.strip_prefix(b"W/") == Some(etag))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(lines: &[&str]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for line in lines {
            map.append(IF_NONE_MATCH, HeaderValue::from_str(line).unwrap());
        }
        map
    }

    #[test]
    fn entity_tags_are_16_hex_digits_in_quotes() {
        let assets = Assets::new().unwrap();
        for (path, _, content) in FILES {
            let tag = assets.get(path).unwrap().etag.to_str().unwrap().to_owned();
            assert_eq!(tag.len(), 18, "{tag}");
            assert!(tag.starts_with('"') && tag.ends_with('"'));
            assert!(
                tag[1..17]
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            );
            let digest = Sha256::digest(content);
            let expected: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(&tag[1..17], expected);
        }
    }

    #[test]
    fn if_none_match_rules() {
        let tag = br#""0123456789abcdef""#;
        assert!(if_none_match(&headers(&[r#""0123456789abcdef""#]), tag));
        assert!(if_none_match(&headers(&[r#"W/"0123456789abcdef""#]), tag));
        assert!(if_none_match(&headers(&["*"]), tag));
        assert!(if_none_match(
            &headers(&[r#""x", "0123456789abcdef""#]),
            tag
        ));
        assert!(if_none_match(
            &headers(&[r#""x""#, r#" "0123456789abcdef" "#]),
            tag
        ));
        assert!(!if_none_match(&headers(&[]), tag));
        assert!(!if_none_match(&headers(&[r#""0123456789abcdee""#]), tag));
        assert!(!if_none_match(&headers(&["0123456789abcdef"]), tag));
    }

    #[test]
    fn every_asset_path_is_reserved() {
        for (path, _, _) in FILES {
            assert!(crate::policy::is_reserved(path.as_bytes()), "{path}");
        }
    }
}
