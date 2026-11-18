use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

use regex::Regex;
use tauri::{Emitter, Manager, State};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::broadcast;

mod tts;
#[cfg(target_os = "windows")]
mod windows_capture;

// ============================================================
// 常量
// ============================================================

/// XOR 解密密钥 (同 window.py: KEY = 0b10100101)
const XOR_KEY: u8 = 0xA5;
/// PCAPdroid / Windows 抓包连接端口
const PCAP_SERVER_PORT: u16 = 16000;

/// 毒化 Mutex 时不解锁 panic，而是恢复内部值继续运行
fn lock_poison_ok<T>(mu: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mu.lock().unwrap_or_else(|e| e.into_inner())
}

/// 安全地从 4 字节切片构造 u32（不会 panic）
fn read_u32_le(slice: &[u8]) -> Option<u32> {
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn read_u32_be(slice: &[u8]) -> Option<u32> {
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

/// 将错误信息写入 errors.txt（复刻原项目）
fn log_error(e: &dyn std::fmt::Display) {
    let msg = format!("{}\n{}\n", e, "=".repeat(40));
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("errors.txt")
        .map(|mut f| {
            use std::io::Write;
            let _ = f.write_all(msg.as_bytes());
        });
}

// ============================================================
// 数据结构
// ============================================================

/// 配置（对应 config.json）
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Config {
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub window_name: String,
    #[serde(default = "default_no_repeat")]
    pub no_repeat: bool,
}

fn default_no_repeat() -> bool { true }

impl Default for Config {
    fn default() -> Self {
        Self {
            keywords: vec![],
            window_name: String::new(),
            no_repeat: true,
        }
    }
}

/// 村庄信息 (同 message.py: Village)
#[derive(Debug, Clone, serde::Serialize)]
pub struct VillageInfo {
    pub world: u32,
    pub location: String,
    pub name: String,
}

impl std::fmt::Display for VillageInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}{}{}", self.world, self.location, self.name)
    }
}

/// 解析后的消息 (同 message.py: Message)
#[derive(Debug, Clone)]
struct ParsedMessage {
    text: String,
    #[allow(dead_code)]
    sender: String,
    nickname: String,
    village: Option<VillageInfo>,
}

/// 发给前端的消息枚举
#[derive(Debug, Clone, serde::Serialize)]
#[serde(tag = "type", content = "payload")]
enum FrontendMessage {
    Village { village: String, message: String },
    /// Seen 现在携带消息文本 + 时间戳（秒），去重交给前端
    Seen { text: String, timestamp: u64 },
}

// ============================================================
// Tauri 托管状态
// ============================================================

pub struct ProcessorState {
    config: Mutex<Config>,
    seen_messages: Mutex<HashSet<String>>,
    /// 是否正在处理（对应原项目 MessageProcessor.running）
    running: Mutex<bool>,
}

// ============================================================
// Tauri 命令
// ============================================================

#[tauri::command]
fn start_capture(state: State<ProcessorState>, config: Config) -> Result<(), String> {
    let mut c = lock_poison_ok(&state.config);
    *c = config;
    let mut running = lock_poison_ok(&state.running);
    *running = true;
    println!("[Capture] Started");
    Ok(())
}

#[tauri::command]
fn stop_capture(state: State<ProcessorState>) -> Result<(), String> {
    let mut running = lock_poison_ok(&state.running);
    *running = false;
    println!("[Capture] Stopped");
    Ok(())
}

#[tauri::command]
fn get_status(state: State<ProcessorState>) -> Result<bool, String> {
    let running = lock_poison_ok(&state.running);
    Ok(*running)
}

/// Windows: 启动抓包
#[tauri::command]
#[cfg(target_os = "windows")]
fn start_windows_capture() -> Result<(), String> {
    eprintln!("[Tauri] 启动 Windows 抓包...");
    windows_capture::start_capture_by_window(
        Regex::new("^奶块\\s*\\[.+\\]$").unwrap(),  // 窗口名
        16000,               // 发到本机 16000 端口
    )
}

/// Windows: 启动抓包（非 Windows 平台的空实现）
#[tauri::command]
#[cfg(not(target_os = "windows"))]
fn start_windows_capture() -> Result<(), String> {
    eprintln!("[Tauri] 非 Windows 平台，忽略抓包请求");
    Ok(())
}

/// Windows: 停止抓包
#[tauri::command]
#[cfg(target_os = "windows")]
fn stop_windows_capture() -> Result<(), String> {
    eprintln!("[Tauri] 停止 Windows 抓包...");
    windows_capture::stop_capture();
    Ok(())
}

/// Windows: 停止抓包（非 Windows 平台的空实现）
#[tauri::command]
#[cfg(not(target_os = "windows"))]
fn stop_windows_capture() -> Result<(), String> {
    eprintln!("[Tauri] 非 Windows 平台，忽略停止抓包请求");
    Ok(())
}

/// 获取当前操作系统平台
#[tauri::command]
fn get_platform() -> String {
    #[cfg(target_os = "windows")]
    return "windows".to_string();
    #[cfg(target_os = "linux")]
    return "linux".to_string();
    #[cfg(target_os = "macos")]
    return "macos".to_string();
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    return "unknown".to_string();
}

// ============================================================
// 入口
// ============================================================

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let config = Config::default(); // 配置由前端从 localStorage 推送

    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(ProcessorState {
            config: Mutex::new(config),
            seen_messages: Mutex::new(HashSet::new()),
            running: Mutex::new(false), // 默认暂停，前端点"开始"后启动
        })
        .setup(|app| {
            let handle = app.handle().clone();

            // Windows: 检测wpcap.dll是否可用
            #[cfg(target_os = "windows")]
            {
                eprintln!("[Setup] 检测wpcap.dll...");
                // 尝试列出网卡，这会触发wpcap.dll的加载
                match pcap::Device::list() {
                    Ok(devices) => {
                        eprintln!("[Setup] wpcap.dll加载成功，找到{}个网卡", devices.len());
                    }
                    Err(e) => {
                        eprintln!("[Setup] wpcap.dll加载失败: {}", e);
                        eprintln!("[Setup] 请确保已安装Npcap并选择'WinPcap API兼容模式'");
                    }
                }
            }

            // 初始化 TTS（在主线程，Android 必须）
            if !tts::init_tts() {
                eprintln!("[TTS] 初始化失败");
            }

            // channel: 包处理线程 → 前端事件桥接
            let (tx, _rx) = broadcast::channel::<FrontendMessage>(1024);

            // 桥接任务
            let mut rx = tx.subscribe();
            let emit_handle = handle.clone();
            tauri::async_runtime::spawn(async move {
                while let Ok(msg) = rx.recv().await {
                    match msg {
                        FrontendMessage::Village { village, message } => {
                            let payload = serde_json::json!({
                                "village": village,
                                "message": message,
                            });
                            let _ = emit_handle.emit("village-message", payload);
                        }
                        FrontendMessage::Seen { text, timestamp } => {
                            let payload = serde_json::json!({
                                "text": text,
                                "timestamp": timestamp,
                            });
                            let _ = emit_handle.emit("seen-message", payload);
                        }
                    }
                }
            });

            // 先启动 TCP 服务器
            let server_handle = handle.clone();
            let tx_clone = tx.clone();
            tauri::async_runtime::spawn(async move {
                eprintln!("[Setup] 启动 TCP 服务器...");
                if let Err(e) = start_server(server_handle, tx_clone).await {
                    eprintln!("[Setup] TCP 服务器启动失败: {}", e);
                }
            });

            // Windows: 不自动启动抓包，等用户点击按钮
            #[cfg(target_os = "windows")]
            {
                eprintln!("[Setup] Windows 抓包已就绪，等待用户启动...");
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![start_capture, stop_capture, get_status, start_windows_capture, stop_windows_capture, get_platform])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

// ============================================================
// TCP 服务器
// ============================================================

async fn start_server(
    handle: tauri::AppHandle,
    tx: broadcast::Sender<FrontendMessage>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let addr = format!("0.0.0.0:{}", PCAP_SERVER_PORT);
    let listener = TcpListener::bind(&addr).await?;
    println!("[PCAP Server] Listening on {}", addr);

    loop {
        let (socket, remote_addr) = listener.accept().await?;
        println!("[PCAP Server] Connected: {}", remote_addr);
        handle.emit("server-status", &format!("connected: {}", remote_addr))?;

        let tx = tx.clone();
        let h = handle.clone();
        tauri::async_runtime::spawn(async move {
            if let Err(e) = handle_connection(socket, remote_addr, tx, h).await {
                eprintln!("[PCAP {}] Error: {}", remote_addr, e);
            }
            println!("[PCAP {}] Disconnected", remote_addr);
        });
    }
}

// ============================================================
// PCAP 连接处理
// ============================================================

async fn handle_connection(
    mut socket: tokio::net::TcpStream,
    _addr: std::net::SocketAddr,
    tx: broadcast::Sender<FrontendMessage>,
    handle: tauri::AppHandle,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut buf = vec![0u8; 65536];

    // 读取 PCAP Global Header (24 bytes)
    socket.read_exact(&mut buf[..24]).await?;
    let magic = read_u32_le(&buf[0..4]).ok_or("Failed to read PCAP magic")?;
    let little_endian = magic == 0xa1b2c3d4;

    if !little_endian && magic != 0xd4c3b2a1 {
        return Err("Invalid PCAP magic number".into());
    }

    // 循环读取 PCAP 包
    let mut packet_count = 0u64;
    loop {
        // 16-byte packet header
        match socket.read_exact(&mut buf[..16]).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                eprintln!("[PCAP Server] Connection closed, total packets: {}", packet_count);
                break;
            }
            Err(e) => {
                eprintln!("[PCAP Server] Read error: {}", e);
                return Err(e.into());
            }
        }

        let (ts_sec, ts_usec, incl_len) = if little_endian {
            let s = read_u32_le(&buf[0..4]).ok_or("short PCAP header")?;
            let u = read_u32_le(&buf[4..8]).ok_or("short PCAP header")?;
            let l = read_u32_le(&buf[8..12]).ok_or("short PCAP header")?;
            (s, u, l)
        } else {
            let s = read_u32_be(&buf[0..4]).ok_or("short PCAP header")?;
            let u = read_u32_be(&buf[4..8]).ok_or("short PCAP header")?;
            let l = read_u32_be(&buf[8..12]).ok_or("short PCAP header")?;
            (s, u, l)
        };

        if incl_len == 0 || incl_len > 65500 {
            eprintln!("[PCAP Server] Invalid packet length: {}", incl_len);
            continue;
        }

        let data_len = incl_len as usize;
        socket.read_exact(&mut buf[..data_len]).await?;
        let packet_data = &buf[..data_len];

        packet_count += 1;
        if packet_count % 100 == 0 {
            eprintln!("[PCAP Server] Received {} packets", packet_count);
        }

        // 提取 TCP payload
        let tcp_payload = extract_tcp_payload(packet_data);

        if let Some(payload) = tcp_payload {
            if !payload.is_empty() {
                eprintln!("[PCAP Server] Packet #{}: {} bytes payload", packet_count, payload.len());
                process_game_packet(&handle, &tx, payload, ts_sec, ts_usec).await;
            } else {
                eprintln!("[PCAP Server] Packet #{}: empty payload", packet_count);
            }
        } else {
            eprintln!("[PCAP Server] Packet #{}: no TCP payload (maybe UDP or non-TCP)", packet_count);
        }
    }

    Ok(())
}

// ============================================================
// 网络层解析：Ethernet → IPv4 → TCP → payload
// ============================================================

fn extract_tcp_payload(data: &[u8]) -> Option<&[u8]> {
    if data.len() < 34 {
        return None; // 最小: 14(Ethernet) + 20(IP) + 0(TCP payload)
    }

    // 检查 Ethernet II 帧 (类型 0x0800 = IPv4)
    let ip_offset: usize = if data.len() >= 14 && data[12] == 0x08 && data[13] == 0x00 {
        14
    } else {
        0 // 假设裸 IP
    };

    let ip = &data[ip_offset..];
    if ip.len() < 20 {
        return None;
    }

    let version = ip[0] >> 4;
    if version != 4 {
        return None;
    }

    let ihl = (ip[0] & 0x0F) as usize * 4;
    let proto = ip[9];

    // 只处理 TCP (proto = 6)
    if proto != 6 {
        return None;
    }

    if ip.len() < ihl + 20 {
        return None; // TCP 头至少 20 字节
    }

    let tcp = &ip[ihl..];
    let tcp_data_offset = ((tcp[12] >> 4) & 0x0F) as usize * 4;

    if tcp.len() < tcp_data_offset {
        return None;
    }

    Some(&tcp[tcp_data_offset..])
}

// ============================================================
// 游戏包处理（复刻 window.py MessageProcessor.handle）
// ============================================================

async fn process_game_packet(
    handle: &tauri::AppHandle,
    tx: &broadcast::Sender<FrontendMessage>,
    payload: &[u8],
    _ts_sec: u32,
    _ts_usec: u32,
) {
    // 复刻原项目 window.py 的 try/except Exception 保护
    if let Err(e) = try_process_game_packet(handle, tx, payload).await {
        let msg = format!("[process_game_packet] Error: {}", e);
        eprintln!("{}", msg);
        log_error(&msg);
    }
}

async fn try_process_game_packet(
    handle: &tauri::AppHandle,
    tx: &broadcast::Sender<FrontendMessage>,
    payload: &[u8],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // 检查是否暂停（原项目 MessageProcessor.running）
    {
        let state = handle.state::<ProcessorState>();
        let running = lock_poison_ok(&state.running);
        if !*running {
            return Ok(());
        }
    }

    // 1. XOR 解密 (KEY = 0b10100101)
    let decrypted: Vec<u8> = payload.iter().map(|b| XOR_KEY ^ b).collect();

    // 2. 提取消息
    let messages = extract_messages(&decrypted);
    if messages.is_empty() {
        return Ok(());
    }

    let state = handle.state::<ProcessorState>();
    let mut seen = lock_poison_ok(&state.seen_messages);
    let config = lock_poison_ok(&state.config);
    let keywords = config.keywords.clone();
    let no_repeat = config.no_repeat;

    for msg in &messages {
        // 3a. 村庄交易信息
        if let Some(ref v) = msg.village {
            let village_str = format!("{}", v);
            let _ = tx.send(FrontendMessage::Village {
                village: village_str,
                message: msg.text.clone(),
            });
        }

        // 3b. 关键词匹配
        let combined = format!("{} ({}): {}", msg.nickname, msg.sender, msg.text);
        let matched = keywords.iter().any(|kw| msg.text.contains(kw));

        if matched {
            // 获取当前时间戳（秒）
            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            // 始终发给前端（前端负责去重和时间记录）
            let _ = tx.send(FrontendMessage::Seen {
                text: combined.clone(),
                timestamp,
            });

            // TTS 播报：仅在非重复或 no_repeat 关闭时朗读
            let is_dup = is_duplicate(&seen, &combined);
            if !is_dup || !no_repeat {
                let readable = to_readable(&msg.nickname, &msg.text);
                if let Err(e) = tts::speak(&readable) {
                    eprintln!("[TTS] 播报失败: {}", e);
                }
            }
            if !is_dup {
                seen.insert(combined.clone());
            }
        }
    }

    Ok(())
}

/// 找到 <= index 的最近 UTF-8 字符边界（稳定版 floor_char_boundary）
fn floor_char_boundary(s: &str, mut index: usize) -> usize {
    while index > 0 && !s.is_char_boundary(index) {
        index -= 1;
    }
    index
}

/// 去重：同 isIdentical 逻辑
/// 注意：中文消息在 UTF-8 中每个字占 3 字节，按字节索引切片会 panic。
/// 使用 floor_char_boundary 确保在合法的 UTF-8 边界上切分。
fn is_duplicate(seen: &HashSet<String>, msg: &str) -> bool {
    for prev in seen.iter() {
        if msg.len() > 10 && prev.len() > 10 {
            let l = msg.len().min(prev.len());
            if l > 4 {
                let cut = l - 4;
                let msg_end = floor_char_boundary(msg, cut);
                let prev_end = floor_char_boundary(prev, cut);
                if msg[..msg_end] == prev[..prev_end] {
                    return true;
                }
            }
        } else if msg == prev {
            return true;
        }
    }
    false
}

// ============================================================
// 消息协议解析（复刻 message.py extract / scan_* ）
// ============================================================

/// extract(byts) → list[Message]
fn extract_messages(data: &[u8]) -> Vec<ParsedMessage> {
    let mut pos = 0usize;
    let mut messages = Vec::new();

    while pos < data.len() {
        if data[pos] == 0x08 {
            // 扫描 \b\b\b
            let (new_pos, valid) = scan_three_backspace(data, pos);
            pos = new_pos;
            if !valid {
                continue;
            }

            // 扫描消息文本（到 0x1a）
            let (new_pos, text) = match scan_message(data, pos) {
                Ok(r) => r,
                Err(_) => break,
            };
            pos = new_pos;

            // 扫描用户名（到 "）
            let (new_pos, username) = match scan_username(data, pos) {
                Ok(r) => r,
                Err(_) => break,
            };
            pos = new_pos;

            // 扫描昵称（到 0...: 模式）
            let (new_pos, nickname) = match scan_nickname(data, pos) {
                Ok(r) => r,
                Err(_) => break,
            };
            pos = new_pos;

            // UTF-8 解码
            let text = String::from_utf8_lossy(&text).to_string();
            let username = String::from_utf8_lossy(&username).to_string();
            let nickname = String::from_utf8_lossy(&nickname).to_string();

            // 裁剪文本 (trim: 去掉末尾的 A-Za-z0-9/* )
            let trimmed = trim_text(&text);

            // 检测村庄
            let village = detect_village(&trimmed);

            messages.push(ParsedMessage {
                text: trimmed,
                sender: username,
                nickname,
                village,
            });
        } else {
            pos += 1;
        }
    }

    messages
}

/// scan_three_backspace: 检测 3byte/4byte 字符宽的 \b\b\b
fn scan_three_backspace(data: &[u8], pos: usize) -> (usize, bool) {
    // 3 字节宽 (每个字符 4 字节间隔, 含 1 字节的 \b)
    if pos + 12 <= data.len()
        && data[pos] == 0x08
        && data[pos + 4] == 0x08
        && data[pos + 8] == 0x08
    {
        return (pos + 12, true);
    }
    // 4 字节宽 (每个字符 5 字节间隔?)
    if pos + 13 <= data.len()
        && data[pos] == 0x08
        && data[pos + 5] == 0x08
        && data[pos + 9] == 0x08
    {
        return (pos + 13, true);
    }
    // 不匹配，跳过 1 字节
    if pos + 13 <= data.len() {
        (pos + 1, false)
    } else {
        (data.len(), false)
    }
}

/// scan_message: 读取到 0x1a，再跳过 2 字节
fn scan_message(data: &[u8], mut pos: usize) -> Result<(usize, Vec<u8>), ()> {
    let start = pos;
    while pos < data.len() {
        if data[pos] == 0x1a {
            return Ok((pos + 2, data[start..pos].to_vec()));
        }
        pos += 1;
    }
    Err(())
}

/// scan_username: 读取到 '"'，再跳过 2 字节
fn scan_username(data: &[u8], mut pos: usize) -> Result<(usize, Vec<u8>), ()> {
    let start = pos;
    while pos < data.len() {
        if data[pos] == b'"' {
            return Ok((pos + 2, data[start..pos].to_vec()));
        }
        pos += 1;
    }
    Err(())
}

/// scan_nickname: 读取到模式 "0 ? :"
fn scan_nickname(data: &[u8], mut pos: usize) -> Result<(usize, Vec<u8>), ()> {
    let start = pos;
    while pos < data.len() {
        if data[pos] == b'0' && pos + 2 < data.len() && data[pos + 2] == b':' {
            return Ok((pos + 2, data[start..pos].to_vec()));
        }
        pos += 1;
    }
    Err(())
}

// ============================================================
// trim: 去掉末尾的 A-Za-z0-9/* 字符
// ============================================================

static TRIM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9/*]+$").unwrap());

fn trim_text(s: &str) -> String {
    TRIM_RE.replace(s, "").to_string()
}

// ============================================================
// 村庄检测（复刻 message.py Message.detect_village）
// ============================================================

static VILLAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"([1-3][0-9]?|[1-9])(东|南|西|北|中|东北|东南|西北|西南|左上|左下|右上|右下)(.+?)(收|[^A-Za-z\u4e00-\u9fa5]|出|摊位|货架|机器人)"
    ).unwrap()
});

fn detect_village(text: &str) -> Option<VillageInfo> {
    let caps = VILLAGE_RE.captures(text)?;

    let world: u32 = caps.get(1)?.as_str().parse().ok()?;
    let raw_location = caps.get(2)?.as_str();
    let mut name = caps.get(3)?.as_str().to_string();

    // 村庄名截断到 4 字符
    if name.chars().count() > 4 {
        name = name.chars().take(4).collect();
    }

    // 相对方向转绝对方向
    let location = convert_location(raw_location);

    Some(VillageInfo {
        world,
        location: location.to_string(),
        name,
    })
}

/// 相对方向 → 绝对方向 (同 message.py MAP)
fn convert_location(loc: &str) -> &str {
    match loc {
        "东" => "东",
        "南" => "南",
        "西" => "西",
        "北" => "北",
        "中" => "中",
        "东北" => "东北",
        "东南" => "东南",
        "西北" => "西北",
        "西南" => "西南",
        "右上" => "东北",
        "右下" => "东南",
        "左上" => "西北",
        "左下" => "西南",
        _ => loc,
    }
}

// ============================================================
// 文本转可读格式（用于通知内容）
// ============================================================

static CHINESE_NUM_MAP: LazyLock<HashMap<char, &str>> = LazyLock::new(|| {
    HashMap::from([
        ('1', "幺"),
        ('2', "二"),
        ('3', "三"),
        ('4', "四"),
        ('5', "五"),
        ('6', "六"),
        ('7', "七"),
        ('8', "八"),
        ('9', "九"),
        ('0', "零"),
        ('/', "或"),
    ])
});

fn chinese_num(s: &str) -> String {
    s.chars()
        .filter_map(|c| CHINESE_NUM_MAP.get(&c).copied())
        .collect()
}

static TNUM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(t[3-9]){2,6}").unwrap());

static ARMOR_RE: LazyLock<fancy_regex::Regex> = LazyLock::new(|| {
    let tnames = [
        "能量", "圣殿", "梦魇", "堕落", "T3", "t3", "魂珠", "魂铸",
        "深渊", "黑", "黑暗", "T4", "t4", "无畏", "雨落", "羽落",
        "神圣", "T5", "t5", "亚文", "雅文", "雅雯", "亚玟", "卓尔",
        "艾达", "T6", "t6", "毁灭", "吞噬", "吞", "轮回", "T7", "t7",
        "断浪", "逆流", "唤潮", "T8", "t8",
    ];
    let tname_expr = tnames.join("|");
    let pattern = format!(
        r"([1-9/]{{2,3}})(以上|)(抗|护|锋|)({})(?![皮毛定锭])",
        tname_expr
    );
    fancy_regex::Regex::new(&pattern).unwrap()
});

static EMOJI_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<(.+?)>").unwrap());

/// 将游戏消息转换为可读文本（用于通知）
fn to_readable(nickname: &str, text: &str) -> String {
    let mut s = text.to_lowercase();
    s = s.replace(' ', "、");
    s = s.replace("4399", &chinese_num("4399"));

    s = TNUM_RE
        .replace_all(&s, |caps: &regex::Captures| {
            let matched = &caps[0];
            let parts: Vec<&str> = matched.split('t').filter(|p| !p.is_empty()).collect();
            parts
                .iter()
                .map(|p| format!("t{}", p))
                .collect::<Vec<_>>()
                .join("、")
        })
        .to_string();

    s = ARMOR_RE
        .replace_all(&s, |caps: &fancy_regex::Captures| {
            let num_part = caps.get(1).map_or("", |m| m.as_str());
            let shang = caps.get(2).map_or("", |m| m.as_str());
            let affix = caps.get(3).map_or("", |m| m.as_str());
            let name = caps.get(4).map_or("", |m| m.as_str());
            format!("、{}{}{}{}、", chinese_num(num_part), shang, affix, name)
        })
        .to_string();

    s = EMOJI_RE.replace_all(&s, "、$1emoji、").to_string();

    s = s.replace("同行", "同杭");

    format!("{} 说 {}", nickname, s)
}
