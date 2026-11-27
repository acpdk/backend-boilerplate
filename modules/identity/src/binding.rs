use axum::{
    Json,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::Value;

use crate::{cookies, session};

const HEADER: &str = "x-client-binding";

pub(crate) fn read<'a>(headers: &'a HeaderMap, cookie: &str) -> Option<&'a str> {
    if session::is_native(headers) {
        headers.get(HEADER)?.to_str().ok().filter(|value| !value.is_empty())
    } else {
        cookies::get(headers, cookie)
    }
}

pub(crate) fn issue(
    headers: &HeaderMap,
    status: StatusCode,
    cookie: &str,
    binding: &str,
    max_age: u64,
    mut body: Value,
) -> Response {
    if session::is_native(headers) {
        body["binding"] = Value::String(binding.to_owned());
        return (status, Json(body)).into_response();
    }
    (status, cookies::set(cookie, binding, max_age), Json(body)).into_response()
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(*name, HeaderValue::from_static(value));
        }
        map
    }

    #[test]
    fn native_clients_send_the_binding_in_a_header() {
        let native =
            headers(&[("x-session-transport", "bearer"), (HEADER, "abc"), ("cookie", "__Host-magic=xyz")]);
        assert_eq!(read(&native, "__Host-magic"), Some("abc"));
    }

    #[test]
    fn browsers_only_use_the_cookie() {
        let browser =
            headers(&[("sec-fetch-site", "same-origin"), (HEADER, "abc"), ("cookie", "__Host-magic=xyz")]);
        assert_eq!(read(&browser, "__Host-magic"), Some("xyz"));
        let forged = headers(&[
            ("x-session-transport", "bearer"),
            ("origin", "https://evil.example"),
            (HEADER, "abc"),
        ]);
        assert_eq!(read(&forged, "__Host-magic"), None);
    }

    #[test]
    fn empty_header_is_no_binding() {
        assert_eq!(read(&headers(&[("x-session-transport", "bearer"), (HEADER, "")]), "__Host-magic"), None);
    }
}
