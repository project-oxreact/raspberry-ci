use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let ui_dist = manifest_dir.join("../../ui/dist");
    println!("cargo:rerun-if-changed={}", ui_dist.display());

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let dest = out_dir.join("embedded_ui.rs");

    let mut entries = Vec::new();
    if ui_dist.exists() {
        collect_files(&ui_dist, &ui_dist, &mut entries);
    }

    let mut code = String::from("pub fn get_embedded_ui_asset(path: &str) -> Option<(&'static [u8], &'static str)> {\n    match path {\n");
    for (url_path, abs_path) in &entries {
        let mime = guess_mime(url_path);
        let abs_str = abs_path.to_string_lossy().replace('\\', "\\\\");
        code.push_str(&format!(
            "        \"{url_path}\" => Some((include_bytes!(\"{abs_str}\"), \"{mime}\")),\n"
        ));
    }
    code.push_str("        _ => None,\n    }\n}\n");
    fs::write(dest, code).unwrap();
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<_> = rd.flatten().collect();
    items.sort_by_key(|e| e.file_name());
    for entry in items {
        let path = entry.path();
        if path.is_dir() {
            collect_files(root, &path, out);
        } else if path.is_file() {
            println!("cargo:rerun-if-changed={}", path.display());
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, fs::canonicalize(&path).unwrap_or(path)));
        }
    }
}

fn guess_mime(path: &str) -> &'static str {
    if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".js") || path.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".json") {
        "application/json"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".woff2") {
        "font/woff2"
    } else {
        "application/octet-stream"
    }
}
