fn main() {
    let config = slint_build::CompilerConfiguration::new()
        .with_edition((1, 19))
        .with_style("native".into())
        .embed_resources(slint_build::EmbedResourcesKind::EmbedFiles);
    slint_build::compile_with_config("ui/commutator.slint", config).unwrap();
}
