# 设置环境变量使用系统证书
$env:CARGO_HTTP_CHECK_REVOKE = "false"
$env:CARGO_HTTP_SSL_VERIFY = "true"
$env:REQWEST_CA_BUNDLE = ""  # 让 reqwest 使用系统证书

# 运行 tauri build
bun run tauri build
