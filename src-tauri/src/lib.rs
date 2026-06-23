use std::net::SocketAddr;

use tauri::Emitter;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::broadcast;

// ---- Data structures ----

/// Parsed packet info sent to the frontend via Channel → Tauri event
#[derive(Debug, Clone, serde::Serialize)]
pub struct PacketInfo {
    pub source: String,           // PCAPdroid 连接地址
    pub timestamp_sec: u32,       // PCAP 秒时间戳
    pub timestamp_usec: u32,      // PCAP 微秒时间戳
    pub length: u32,              // 包实际长度
    pub src_ip: Option<String>,   // 源 IP
    pub dst_ip: Option<String>,   // 目的 IP
    pub src_port: Option<u16>,    // 源端口 (TCP/UDP)
    pub dst_port: Option<u16>,    // 目的端口 (TCP/UDP)
    pub protocol: Option<String>, // 协议名
    pub raw_size: u32,            // 原始包大小
}

struct PcapGlobalHeader {
    magic_number: u32,
    _snaplen: u32,
    _network: u32,
}

struct PcapPacketHeader {
    ts_sec: u32,
    ts_usec: u32,
    incl_len: u32,
    orig_len: u32,
}

// ---- Tauri commands ----

#[tauri::command]
fn greet(name: &str) -> String {
    format!("Hello, {}! You've been greeted from Rust!", name)
}

// ---- Entry point ----

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let handle = app.handle().clone();

            // 创建 broadcast channel：PCAP 解析线程 → Tauri 事件桥接线程
            let (tx, _rx) = broadcast::channel::<PacketInfo>(1024);

            // 桥接任务：从 Channel 读取并 emit Tauri 事件到前端
            let mut rx = tx.subscribe();
            let emit_handle = handle.clone();
            tauri::async_runtime::spawn(async move {
                while let Ok(packet) = rx.recv().await {
                    let _ = emit_handle.emit("pcap-packet", &packet);
                }
            });

            // 启动 TCP 服务器，监听 PCAPdroid 的连接
            let server_handle = handle.clone();
            tauri::async_runtime::spawn(async move {
                if let Err(e) = start_server(server_handle, tx).await {
                    eprintln!("[PCAP Server] Fatal error: {}", e);
                }
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![greet])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

// ---- TCP Server ----

const PCAP_SERVER_PORT: u16 = 19000;

async fn start_server(
    handle: tauri::AppHandle,
    tx: broadcast::Sender<PacketInfo>,
) -> Result<(), Box<dyn std::error::Error>> {
    let addr = format!("0.0.0.0:{}", PCAP_SERVER_PORT);
    let listener = TcpListener::bind(&addr).await?;
    println!("[PCAP Server] Listening on {}", addr);
    handle.emit("server-status", &format!("listening on :{}", PCAP_SERVER_PORT))?;

    loop {
        let (socket, remote_addr) = listener.accept().await?;
        println!("[PCAP Server] New connection from: {}", remote_addr);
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

async fn handle_connection(
    mut socket: tokio::net::TcpStream,
    addr: SocketAddr,
    tx: broadcast::Sender<PacketInfo>,
    handle: tauri::AppHandle,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut buf = vec![0u8; 65536];

    // Step 1: 读取 PCAP Global Header（24 字节）
    socket.read_exact(&mut buf[..24]).await?;
    let global_header = parse_global_header(&buf[..24])?;
    let little_endian = global_header.magic_number == 0xa1b2c3d4;

    println!(
        "[PCAP {}] Header OK | snaplen={} network={} le={}",
        addr, global_header._snaplen, global_header._network, little_endian
    );

    // Step 2: 循环读取 Packet Header (16B) + Packet Data
    loop {
        // 读取 Packet Header
        match socket.read_exact(&mut buf[..16]).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                break; // 正常关闭
            }
            Err(e) => {
                handle.emit("server-status", &format!("read error {}: {}", addr, e))?;
                return Err(e.into());
            }
        }

        let pkt_header = parse_packet_header(&buf[..16], little_endian)?;

        if pkt_header.incl_len == 0 || pkt_header.incl_len > 65535 {
            continue; // 跳过异常包
        }

        // 读取 Packet Data
        let data_len = pkt_header.incl_len as usize;
        socket.read_exact(&mut buf[..data_len]).await?;
        let packet_data = &buf[..data_len];

        // 解析 IP 层
        let (src_ip, dst_ip, src_port, dst_port, protocol) = parse_ip_packet(packet_data);

        let info = PacketInfo {
            source: addr.to_string(),
            timestamp_sec: pkt_header.ts_sec,
            timestamp_usec: pkt_header.ts_usec,
            length: pkt_header.incl_len,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            raw_size: pkt_header.orig_len,
        };

        // 通过 broadcast channel 发送 → 桥接任务 emit 到前端
        let _ = tx.send(info);
    }

    Ok(())
}

// ---- PCAP 格式解析 ----

fn parse_global_header(data: &[u8]) -> Result<PcapGlobalHeader, &'static str> {
    Ok(PcapGlobalHeader {
        magic_number: u32::from_le_bytes(data[0..4].try_into().unwrap()),
        _snaplen: u32::from_le_bytes(data[16..20].try_into().unwrap()),
        _network: u32::from_le_bytes(data[20..24].try_into().unwrap()),
    })
}

fn parse_packet_header(data: &[u8], little_endian: bool) -> Result<PcapPacketHeader, &'static str> {
    let read_u32 = |off: usize| -> u32 {
        let bytes: [u8; 4] = data[off..off + 4].try_into().unwrap();
        if little_endian {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        }
    };

    Ok(PcapPacketHeader {
        ts_sec: read_u32(0),
        ts_usec: read_u32(4),
        incl_len: read_u32(8),
        orig_len: read_u32(12),
    })
}

// ---- IPv4 / TCP / UDP 解析 ----

fn parse_ip_packet(
    data: &[u8],
) -> (
    Option<String>,
    Option<String>,
    Option<u16>,
    Option<u16>,
    Option<String>,
) {
    if data.len() < 20 {
        return (None, None, None, None, None);
    }

    // 判断是否为 Ethernet II 帧（前14字节是以太网头，类型字段 0x0800 = IPv4）
    let ip_offset: usize = if data.len() >= 14 && data[12] == 0x08 && data[13] == 0x00 {
        14
    } else {
        0 // 假设裸 IPv4
    };

    let ip = &data[ip_offset..];
    if ip.len() < 20 {
        return (None, None, None, None, None);
    }

    let version = ip[0] >> 4;
    if version != 4 {
        return (None, None, None, None, None); // 只处理 IPv4
    }

    let ihl = (ip[0] & 0x0F) as usize * 4; // IP 头长度（字节）
    let proto = ip[9];

    let src_ip = format!("{}.{}.{}.{}", ip[12], ip[13], ip[14], ip[15]);
    let dst_ip = format!("{}.{}.{}.{}", ip[16], ip[17], ip[18], ip[19]);

    let protocol_name = match proto {
        1 => "ICMP",
        6 => "TCP",
        17 => "UDP",
        _ => "OTHER",
    }
    .to_string();

    // 解析 TCP/UDP 端口
    let (src_port, dst_port) = if (proto == 6 || proto == 17) && ip.len() >= ihl + 4 {
        let transport = &ip[ihl..];
        let sp = u16::from_be_bytes([transport[0], transport[1]]);
        let dp = u16::from_be_bytes([transport[2], transport[3]]);
        (Some(sp), Some(dp))
    } else {
        (None, None)
    };

    (
        Some(src_ip),
        Some(dst_ip),
        src_port,
        dst_port,
        Some(protocol_name),
    )
}
