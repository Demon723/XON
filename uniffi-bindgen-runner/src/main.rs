//! Usage: xon-uniffi-bindgen <path-to-libxon_core.dylib-or-a> <out-dir>
//!
//! Generates Swift sources + module map + umbrella header suitable for
//! inclusion in an XCFramework.

use camino::Utf8PathBuf;
use uniffi_bindgen::bindings::{generate_swift_bindings, SwiftBindingsOptions};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: {} <library-path> <out-dir>", args[0]);
        std::process::exit(2);
    }
    generate_swift_bindings(SwiftBindingsOptions {
        generate_swift_sources: true,
        generate_headers: true,
        generate_modulemap: true,
        library_path: Utf8PathBuf::from(&args[1]),
        out_dir: Utf8PathBuf::from(&args[2]),
        xcframework: true,
        module_name: None,
        modulemap_filename: None,
        metadata_no_deps: true,
        link_frameworks: Vec::new(),
    })
    .expect("uniffi swift bindgen failed");
}
