//! The website names the crate's version, and its index for language models every page.

use std::{fs, path::Path};

#[test]
fn the_website_is_in_step() {
    let site = Path::new(env!("CARGO_MANIFEST_DIR")).join("site");
    let config = fs::read_to_string(site.join("zola.toml")).unwrap();
    let version = format!("version = \"{}\"", env!("CARGO_PKG_VERSION"));
    assert!(config.contains(&version), "site/zola.toml");

    let index = fs::read_to_string(site.join("static/llms.txt")).unwrap();
    for entry in fs::read_dir(site.join("content/docs")).unwrap() {
        let path = entry.unwrap().path();
        let page = path.file_stem().unwrap().to_str().unwrap();
        let link = format!("/docs/{page}/)");
        assert!(
            page == "_index" || index.contains(&link),
            "llms.txt: {page}"
        );
    }
}
