use std::env;
use std::fs;
use std::path::PathBuf;

const REQUIRED_ADMIN_ASSETS: &[&str] = &[
    "../../front/admin/dist/index.html",
    "../../front/admin/dist/js/index.js",
    "../../front/admin/dist/style/bundle.css",
];

fn extract_asset_filename(html: &str, prefix: &str, suffix: &str) -> Option<String> {
    let start = html.find(prefix)? + prefix.len();
    let rest = &html[start..];
    let end = rest.find(suffix)? + suffix.len();
    let name = &rest[..end];
    if !name.is_empty() && !name.contains('"') && !name.contains('/') {
        Some(name.to_string())
    } else {
        None
    }
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));

    for relative_path in REQUIRED_ADMIN_ASSETS {
        println!("cargo:rerun-if-changed={relative_path}");

        let asset_path = manifest_dir.join(relative_path);
        if !asset_path.exists() {
            panic!(
                "missing embedded admin asset: {}\n\nBuild the admin UI first:\n  npm --prefix front/admin run build",
                asset_path.display()
            );
        }
    }

    let index_html = fs::read_to_string(manifest_dir.join("../../front/admin/dist/index.html"))
        .expect("failed to read front/admin/dist/index.html");
    let js_hashed = extract_asset_filename(&index_html, "/js/", ".js").unwrap_or_default();
    let css_hashed = extract_asset_filename(&index_html, "/style/", ".css").unwrap_or_default();

    println!("cargo:rustc-env=OIDC_ADMIN_JS_HASHED={js_hashed}");
    println!("cargo:rustc-env=OIDC_ADMIN_CSS_HASHED={css_hashed}");
}
