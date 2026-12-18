// SPDX-License-Identifier: AGPL-3.0-only
use std::{
    env, fs,
    path::{Path, PathBuf},
};
fn collect(root: &Path, dir: &Path, output: &mut Vec<(String, PathBuf)>) {
    if !dir.exists() {
        return;
    }
    for entry in fs::read_dir(dir).expect("读取 webui 目录") {
        let path = entry.expect("读取资源路径").path();
        if path.is_symlink() {
            continue;
        }
        if path.is_dir() {
            if !["node_modules", ".git", "dist"]
                .contains(&path.file_name().unwrap().to_str().unwrap_or(""))
            {
                collect(root, &path, output);
            }
        } else if matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("html" | "css" | "js" | "svg" | "png" | "ico" | "woff2")
        ) {
            let name = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            output.push((format!("/{name}"), fs::canonicalize(path).unwrap()));
        }
    }
}
fn main() {
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("..");
    println!("cargo:rerun-if-changed={}", root.join("webui").display());
    println!(
        "cargo:rerun-if-changed={}",
        root.join("openapi.yaml").display()
    );
    let mut files = Vec::new();
    collect(&root.join("webui"), &root.join("webui"), &mut files);
    if root.join("openapi.yaml").exists() {
        files.push((
            "/openapi.yaml".to_owned(),
            fs::canonicalize(root.join("openapi.yaml")).unwrap(),
        ));
    }
    files.sort();
    let mut code = String::from("pub static ASSETS: &[(&str, &[u8])] = &[\n");
    for (name, path) in files {
        code.push_str(&format!(
            "({name:?}, include_bytes!({:?})),\n",
            path.to_string_lossy()
        ));
    }
    code.push_str("];\n");
    fs::write(
        PathBuf::from(env::var("OUT_DIR").unwrap()).join("web_assets.rs"),
        code,
    )
    .unwrap();
}
