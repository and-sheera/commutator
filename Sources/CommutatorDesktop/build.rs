fn main() {
    let config = slint_build::CompilerConfiguration::new()
        .with_edition((1, 19))
        .with_style("native".into())
        .embed_resources(slint_build::EmbedResourcesKind::EmbedFiles)
        // Tests find widgets by their accessible labels, which needs element debug info.
        // Release builds that ship to users stay without it.
        .with_debug_info(std::env::var("PROFILE").as_deref() == Ok("debug"));
    // Keep Slint's menu controller and the native macOS menus. Only Windows draws the
    // popup rows itself, including hover, icon tint and the cursor for enabled entries.
    let config = if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        config.with_include_paths(vec![
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui/windows"),
        ])
    } else {
        config
    };
    slint_build::compile_with_config("ui/commutator.slint", config).unwrap();

    // scripts/build-desktop-windows.ps1 compiles the Windows icon and version resource with the
    // toolchain's resource compiler. Other builds, such as tests and macOS, run without it.
    println!("cargo:rerun-if-env-changed=COMMUTATOR_DESKTOP_RESOURCE");
    if let Some(resource) =
        std::env::var_os("COMMUTATOR_DESKTOP_RESOURCE").filter(|path| !path.is_empty())
    {
        let resource = std::path::PathBuf::from(resource);
        println!("cargo:rerun-if-changed={}", resource.display());
        println!("cargo:rustc-link-arg-bins={}", resource.display());
    }
}
