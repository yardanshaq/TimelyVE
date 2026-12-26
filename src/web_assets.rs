/// Embedded static web UI assets shared by `timely-proxy` and `timely-daemon`.
/// Returns `(content_type, bytes, immutable_cache)`.
pub fn lookup(path: &str) -> Option<(&'static str, &'static [u8], bool)> {
    match path {
        "/" | "/index.html" => Some(("text/html; charset=utf-8", include_bytes!("assets/index.html"), false)),
        "/assets/app.css" => Some(("text/css; charset=utf-8", include_bytes!("assets/app.css"), false)),
        "/assets/app.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/app.js"), false)),
        "/assets/ui/core.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/core.js"), false)),
        "/assets/ui/i18n.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/i18n.js"), false)),
        "/assets/ui/cloud.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/cloud.js"), false)),
        "/assets/ui/charts.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/charts.js"), false)),
        "/assets/ui/console.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/console.js"), false)),
        "/assets/ui/tree.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/tree.js"), false)),
        "/assets/ui/views_dc.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/views_dc.js"), false)),
        "/assets/ui/views_node.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/views_node.js"), false)),
        "/assets/ui/views_vm.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/views_vm.js"), false)),
        "/assets/ui/views_ct.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/views_ct.js"), false)),
        "/assets/ui/views_storage.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/views_storage.js"), false)),
        "/assets/ui/row_editor.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/row_editor.js"), false)),
        "/assets/ui/wizards.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/wizards.js"), false)),
        "/assets/ui/events_dc.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/events_dc.js"), false)),
        "/assets/ui/events_node.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/events_node.js"), false)),
        "/assets/ui/events_guest.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/events_guest.js"), false)),
        "/assets/ui/components.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/components.js"), false)),
        "/assets/baloo2.woff2" => Some(("font/woff2", include_bytes!("assets/baloo2.woff2"), true)),
        "/assets/nunito.woff2" => Some(("font/woff2", include_bytes!("assets/nunito.woff2"), true)),
        "/assets/nerd-symbols.woff2" => Some(("font/woff2", include_bytes!("assets/nerd-symbols.woff2"), true)),
        "/assets/logo.png" => Some(("image/png", include_bytes!("assets/logo.png"), true)),
        "/assets/mascot-face.png" => Some(("image/png", include_bytes!("assets/mascot-face.png"), true)),
        "/assets/mascot.png" => Some(("image/png", include_bytes!("assets/mascot.png"), true)),
        "/assets/favicon.ico" | "/favicon.ico" => Some(("image/x-icon", include_bytes!("assets/favicon.ico"), true)),
        "/apple-touch-icon.png" => Some(("image/png", include_bytes!("assets/apple-touch-icon.png"), true)),
        "/assets/favicon.png" => Some(("image/png", include_bytes!("assets/favicon.png"), true)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::lookup;

    #[test]
    fn embedded_web_assets_resolve() {
        let js_paths = [
            "/assets/app.js",
            "/assets/ui/core.js",
            "/assets/ui/i18n.js",
            "/assets/ui/cloud.js",
            "/assets/ui/charts.js",
            "/assets/ui/console.js",
            "/assets/ui/tree.js",
            "/assets/ui/views_dc.js",
            "/assets/ui/views_node.js",
            "/assets/ui/views_vm.js",
            "/assets/ui/views_ct.js",
            "/assets/ui/views_storage.js",
            "/assets/ui/row_editor.js",
            "/assets/ui/wizards.js",
            "/assets/ui/events_dc.js",
            "/assets/ui/events_node.js",
            "/assets/ui/events_guest.js",
            "/assets/ui/components.js",
        ];
        for p in js_paths {
            let (ct, body, imm) = lookup(p).expect("missing js asset");
            assert_eq!(ct, "application/javascript; charset=utf-8");
            assert!(!body.is_empty());
            assert!(!imm);
        }
        assert!(!lookup("/").unwrap().1.is_empty());
        assert!(!lookup("/assets/app.css").unwrap().1.is_empty());
        assert!(lookup("/assets/logo.png").unwrap().2);
        assert!(lookup("/assets/nonexistent.js").is_none());
        let og = super::og_png();
        assert_eq!(&og[1..4], b"PNG");
        assert_eq!(u32::from_be_bytes(og[16..20].try_into().unwrap()), 1200);
        assert_eq!(u32::from_be_bytes(og[20..24].try_into().unwrap()), 630);
    }
}

/// OG image: banner cropped faithfully from the brand sheet Yar approved,
/// 1200x630 and palette-optimized so WhatsApp link previews accept it.
pub fn og_png() -> &'static [u8] {
    static CACHE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    include_bytes!("assets/og.png")
}


/// Like `lookup`, but also serves dynamically rendered assets.
pub fn lookup_owned(path: &str) -> Option<(&'static str, std::borrow::Cow<'static, [u8]>, bool)> {
    if path == "/assets/og.png" {
        return Some(("image/png", std::borrow::Cow::Borrowed(og_png()), true));
    }
    lookup(path).map(|(ct, body, imm)| (ct, std::borrow::Cow::Borrowed(body), imm))
}
