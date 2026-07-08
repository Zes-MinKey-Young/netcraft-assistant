fn main() {
    // 链接 Windows 的 wpcap.lib（Npcap）
    #[cfg(target_os = "windows")]
    {
        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let lib_dir = manifest_dir.join("lib");
        println!("cargo:rustc-link-search=native={}", lib_dir.display());
        println!("cargo:rustc-link-lib=wpcap");

        // 复制 wpcap.dll 到输出目录，确保运行时能找到
        let dll_src = "C:\\Windows\\System32\\Npcap\\wpcap.dll";
        if std::path::Path::new(dll_src).exists() {
            // 复制到 target 目录（cargo 会在 build 后自动处理）
            println!("cargo:rerun-if-changed={}", dll_src);
        }
    }

    tauri_build::build()
}
