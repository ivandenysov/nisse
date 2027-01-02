use askama::Template;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

pub const AUTH_CSS: &str = include_str!("../../templates/auth/auth.css");
pub const ALTCHA_JS: &str = include_str!("../../templates/auth/altcha.js");

struct AssetHashes {
    css_filename: String,
    css_href: String,
    css_csp_hash: String,
    js_filename: String,
    js_src: String,
}

static ASSETS: LazyLock<AssetHashes> = LazyLock::new(|| {
    let css_digest: [u8; 32] = Sha256::digest(AUTH_CSS.as_bytes()).into();
    let css_short = hex_prefix(&css_digest, 6);
    let css_filename = format!("auth.{css_short}.css");
    let css_href = format!("/static/{css_filename}");
    let css_csp_hash = format!("'sha256-{}'", STANDARD.encode(css_digest));

    let js_digest: [u8; 32] = Sha256::digest(ALTCHA_JS.as_bytes()).into();
    let js_short = hex_prefix(&js_digest, 6);
    let js_filename = format!("altcha.{js_short}.js");
    let js_src = format!("/static/{js_filename}");

    AssetHashes {
        css_filename,
        css_href,
        css_csp_hash,
        js_filename,
        js_src,
    }
});

fn hex_prefix(bytes: &[u8], n: usize) -> String {
    bytes.iter().take(n).map(|b| format!("{b:02x}")).collect()
}

pub fn css_filename() -> &'static str {
    &ASSETS.css_filename
}

pub fn js_filename() -> &'static str {
    &ASSETS.js_filename
}

pub fn css_href() -> &'static str {
    &ASSETS.css_href
}

pub fn js_src() -> &'static str {
    &ASSETS.js_src
}

pub fn css_csp_hash() -> &'static str {
    &ASSETS.css_csp_hash
}

#[derive(Template)]
#[template(path = "auth/login.html")]
struct LoginTemplate<'a> {
    css_href: &'a str,
    js_src: &'a str,
    csrf_token: &'a str,
    domain: &'a str,
    next: &'a str,
    error: Option<&'a str>,
    notice: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "auth/invite.html")]
struct InviteTemplate<'a> {
    css_href: &'a str,
    js_src: &'a str,
    csrf_token: &'a str,
    domain: &'a str,
    token: &'a str,
    is_admin: bool,
    error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "auth/reset.html")]
struct ResetTemplate<'a> {
    css_href: &'a str,
    js_src: &'a str,
    csrf_token: &'a str,
    domain: &'a str,
    token: &'a str,
    username: &'a str,
    error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "auth/home.html")]
struct HomeTemplate<'a> {
    css_href: &'a str,
    csrf_token: &'a str,
    domain: &'a str,
    username: &'a str,
    is_admin: bool,
}

#[derive(Template)]
#[template(path = "auth/forbidden.html")]
struct ForbiddenTemplate<'a> {
    css: &'a str,
    domain: &'a str,
    slug: &'a str,
    username: &'a str,
}

#[derive(Template)]
#[template(path = "auth/message.html")]
struct MessageTemplate<'a> {
    css_href: &'a str,
    title: &'a str,
    heading: &'a str,
    message: &'a str,
}

pub fn render_login(
    domain: &str,
    next: &str,
    csrf_token: &str,
    error: Option<&str>,
    notice: Option<&str>,
) -> String {
    LoginTemplate {
        css_href: css_href(),
        js_src: js_src(),
        csrf_token,
        domain,
        next,
        error,
        notice,
    }
    .render()
    .expect("login template render")
}

pub fn render_invite(
    domain: &str,
    token: &str,
    csrf_token: &str,
    is_admin: bool,
    error: Option<&str>,
) -> String {
    InviteTemplate {
        css_href: css_href(),
        js_src: js_src(),
        csrf_token,
        domain,
        token,
        is_admin,
        error,
    }
    .render()
    .expect("invite template render")
}

pub fn render_reset(
    domain: &str,
    token: &str,
    csrf_token: &str,
    username: &str,
    error: Option<&str>,
) -> String {
    ResetTemplate {
        css_href: css_href(),
        js_src: js_src(),
        csrf_token,
        domain,
        token,
        username,
        error,
    }
    .render()
    .expect("reset template render")
}

pub fn render_message(title: &str, heading: &str, message: &str) -> String {
    MessageTemplate {
        css_href: css_href(),
        title,
        heading,
        message,
    }
    .render()
    .expect("message template render")
}

pub fn render_signed_in_home(
    domain: &str,
    username: &str,
    is_admin: bool,
    csrf_token: &str,
) -> String {
    HomeTemplate {
        css_href: css_href(),
        csrf_token,
        domain,
        username,
        is_admin,
    }
    .render()
    .expect("home template render")
}

pub fn render_forbidden(domain: &str, slug: &str, username: &str) -> String {
    ForbiddenTemplate {
        css: AUTH_CSS,
        domain,
        slug,
        username,
    }
    .render()
    .expect("forbidden template render")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_escape_user_input_and_use_external_assets() {
        let html = render_login(
            "example.com",
            "https://notes.example.com/?a=1&b=\"x\"",
            "csrf_tok_123",
            Some("<script>alert(1)</script>"),
            None,
        );
        assert!(html.contains("&#60;script&#62;alert(1)&#60;/script&#62;"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains(css_href()));
        assert!(html.contains(js_src()));
        assert!(html.contains("name=\"csrf_token\" value=\"csrf_tok_123\""));
        assert!(html.contains("<noscript>"));
        assert!(!html.contains("<style>"));
    }

    #[test]
    fn forbidden_inline_style_matches_csp_sha256_hash_exactly() {
        let html = render_forbidden("example.com", "notes", "bob");
        let start = html.find("<style>").expect("style open") + "<style>".len();
        let end = html[start..].find("</style>").expect("style close") + start;
        let inline_css = &html[start..end];
        let actual_digest: [u8; 32] = Sha256::digest(inline_css.as_bytes()).into();
        let actual_hash = format!("'sha256-{}'", STANDARD.encode(actual_digest));
        assert_eq!(actual_hash, css_csp_hash());
        assert!(!html.contains("<form"));
        assert!(html.contains("https://auth.example.com/"));
    }
}
