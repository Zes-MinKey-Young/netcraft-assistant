#[cfg(target_os = "windows")]
use std::collections::HashSet;
#[cfg(target_os = "windows")]
use std::net::TcpStream;
#[cfg(target_os = "windows")]
use std::ptr;
#[cfg(target_os = "windows")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "windows")]
use std::sync::Arc;
#[cfg(target_os = "windows")]
use pcap_file::pcap::{PcapWriter, PcapHeader, PcapPacket};

/// 全局停止标志
#[cfg(target_os = "windows")]
static STOP_FLAG: once_cell::sync::Lazy<Arc<AtomicBool>> = once_cell::sync::Lazy::new(|| {
    Arc::new(AtomicBool::new(false))
});

#[cfg(target_os = "windows")]
use regex::Regex;
#[cfg(target_os = "windows")]
use windows_sys::Win32::Foundation::*;
#[cfg(target_os = "windows")]
use windows_sys::Win32::UI::WindowsAndMessaging::*;
#[cfg(target_os = "windows")]
use windows_sys::Win32::NetworkManagement::IpHelper::*;
#[cfg(target_os = "windows")]
use windows_sys::Win32::Networking::WinSock::AF_INET;

/// 通过窗口标题找进程 ID（纯 Rust 实现，调用 Windows API）
#[cfg(target_os = "windows")]
fn find_process_by_window(window_title_regex: Regex) -> Option<u32> {
    struct EnumData {
        title: Regex,
        pid: Option<u32>,
    }

    unsafe extern "system" fn enum_windows_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let data = &mut *(lparam as *mut EnumData);

        // 检查窗口是否可见
        if IsWindowVisible(hwnd) == 0 {
            return TRUE;
        }

        // 获取窗口标题
        let len = GetWindowTextLengthW(hwnd);
        if len == 0 {
            return TRUE;
        }

        let mut buf = vec![0u16; (len + 1) as usize];
        GetWindowTextW(hwnd, buf.as_mut_ptr(), len + 1);
        let title = String::from_utf16_lossy(&buf[..len as usize]);

        // 检查标题是否包含目标字符串
        if data.title.is_match(&title) {
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, &mut pid);
            data.pid = Some(pid);
            eprintln!("[Windows抓包] 找到窗口: {} (PID: {})", title, pid);
            return FALSE; // 找到后停止枚举
        }

        TRUE
    }

    let mut data = EnumData {
        title: window_title_regex.clone(),
        pid: None,
    };

    unsafe {
        EnumWindows(
            Some(enum_windows_proc),
            &mut data as *mut _ as LPARAM,
        );
    }

    if data.pid.is_none() {
        eprintln!("[Windows抓包] 未找到窗口: {}", window_title_regex.to_string());
    }

    data.pid
}

/// 获取进程的所有 TCP 端口（调用 Windows IP Helper API）
#[cfg(target_os = "windows")]
fn get_process_tcp_ports(pid: u32) -> HashSet<u16> {
    let mut ports = HashSet::new();

    unsafe {
        // TCP_TABLE_OWNER_PID_ALL = 5
        let table_class = 5i32;

        // 第一次调用获取所需缓冲区大小
        let mut size = 0u32;
        GetExtendedTcpTable(
            ptr::null_mut(),
            &mut size,
            FALSE,
            AF_INET as u32,
            table_class,
            0,
        );

        if size == 0 {
            return ports;
        }

        // 分配缓冲区并第二次调用获取实际数据
        let mut buffer = vec![0u8; size as usize];
        let result = GetExtendedTcpTable(
            buffer.as_mut_ptr() as *mut _,
            &mut size,
            FALSE,
            AF_INET as u32,
            table_class,
            0,
        );

        if result == NO_ERROR {
            // MIB_TCPTABLE_OWNER_PID 结构：
            // DWORD dwNumEntries;
            // MIB_TCPROW_OWNER_PID table[ANY_SIZE];
            let dw_num_entries = *(buffer.as_ptr() as *const u32);
            let num_entries = dw_num_entries as usize;

            eprintln!("[Windows抓包] TCP 连接表共有 {} 个连接", num_entries);

            // table 数组的偏移量是 4 字节（dwNumEntries 的大小）
            let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
            
            for i in 0..num_entries {
                let offset = 4 + i * row_size;
                let row = &*(buffer[offset..].as_ptr() as *const MIB_TCPROW_OWNER_PID);
                
                if row.dwOwningPid == pid {
                    // 端口是网络字节序，需要转换
                    let port = u16::from_be(row.dwLocalPort as u16);
                    eprintln!("[Windows抓包] 找到进程 {} 的 TCP 端口: {}", pid, port);
                    ports.insert(port);
                }
            }
        } else {
            eprintln!("[Windows抓包] GetExtendedTcpTable 失败: {}", result);
        }
    }

    ports
}

/// 启动抓包（通过窗口名找进程，抓该进程的包）
#[cfg(target_os = "windows")]
pub fn start_capture_by_window(window_title_regex: Regex, target_port: u16) -> Result<(), String> {
    // 重置停止标志
    STOP_FLAG.store(false, Ordering::Relaxed);
    eprintln!("[Windows抓包] 重置停止标志");

    // 查找进程 ID
    let pid = find_process_by_window(window_title_regex.clone())
        .ok_or_else(|| format!("找不到窗口: {}", window_title_regex.to_string()))?;

    eprintln!("[Windows抓包] 找到进程 ID: {}", pid);

    // 获取该进程的所有 TCP 端口
    let ports = get_process_tcp_ports(pid);
    eprintln!("[Windows抓包] 找到 {} 个 TCP 端口: {:?}", ports.len(), ports);
    
    if ports.is_empty() {
        return Err("找不到进程的 TCP 连接".to_string());
    }

    // 构造捕获过滤器：只抓与这些端口相关的 TCP 流量
    // "tcp port X" 会匹配源端口或目标端口为 X 的 TCP 包
    let port_filters: Vec<String> = ports.iter()
        .map(|port| format!("tcp port {}", port))
        .collect();
    let capture_filter = port_filters.join(" or ");
    eprintln!("[Windows抓包] 使用过滤器: {}", capture_filter);

    // 启动抓包线程
    let filter = capture_filter.clone();
    eprintln!("[Windows抓包] 启动抓包线程...");
    std::thread::spawn(move || {
        eprintln!("[Windows抓包] 抓包线程已启动");
        if let Err(e) = capture_and_send(&filter, target_port) {
            eprintln!("[Windows抓包] 抓包失败: {}", e);
        }
    });

    Ok(())
}

/// 在一个网卡上抓包并发送到本地端口
#[cfg(target_os = "windows")]
fn capture_on_device(device: pcap::Device, filter: &str, target_port: u16) -> Result<(), String> {
    use pcap::Capture;

    // 跳过 Loopback 网卡，避免抓到自己发的包
    if device.name.contains("Loopback") || device.desc.as_deref().unwrap_or("").contains("Loopback") {
        eprintln!("[Windows抓包] 跳过 Loopback 网卡: {}", device.name);
        return Ok(());
    }

    // 跳过虚拟网卡（WAN Miniport、VMware 等）
    let desc = device.desc.as_deref().unwrap_or("");
    if desc.contains("WAN Miniport") || desc.contains("VMware") || desc.contains("Bluetooth") {
        eprintln!("[Windows抓包] 跳过虚拟网卡: {} ({})", device.name, desc);
        return Ok(());
    }

    eprintln!("[Windows抓包] 在网卡 {} ({}) 上启动抓包", device.name, device.desc.as_deref().unwrap_or(""));

    let mut cap = Capture::from_device(device.name.as_str())
        .map_err(|e| format!("打开网卡 {} 失败: {}", device.name, e))?
        .promisc(true)
        .snaplen(65535)
        .timeout(100)
        .open()
        .map_err(|e| format!("打开捕获 {} 失败: {}", device.name, e))?;

    // 设置过滤器
    cap.filter(filter, true)
        .map_err(|e| format!("设置过滤器失败: {}", e))?;

    // 连接到本地服务器（每个网卡一个连接）
    let addr = format!("127.0.0.1:{}", target_port);
    let stream = TcpStream::connect(&addr)
        .map_err(|e| format!("连接到 {} 失败: {}", addr, e))?;
    eprintln!("[Windows抓包] 网卡 {} 已连接到 {}", device.name, addr);

    // 使用 PcapWriter 标准化构造 pcap 数据
    // PcapHeader::default() 会创建一个标准 pcap header（Ethernet, little-endian）
    let pcap_header = PcapHeader::default();
    let mut pcap_writer = PcapWriter::with_header(stream, pcap_header)
        .map_err(|e| format!("创建 PcapWriter 失败: {}", e))?;
    eprintln!("[Windows抓包] 网卡 {} 已创建 PcapWriter", device.name);

    let mut packet_count = 0u64;

    loop {
        // 检查停止标志
        if STOP_FLAG.load(Ordering::Relaxed) {
            eprintln!("[Windows抓包] 网卡 {} 收到停止信号，退出", device.name);
            break Ok(());
        }

        match cap.next_packet() {
            Ok(packet) => {
                packet_count += 1;

                // 使用 PcapWriter 标准化构造 pcap 数据
                // 构造 PcapPacket（使用 pcap-file 的标准结构）
                let pkt = PcapPacket {
                    timestamp: std::time::Duration::new(
                        packet.header.ts.tv_sec as u64,
                        (packet.header.ts.tv_usec as u32) * 1000, // 微秒转纳秒
                    ),
                    orig_len: packet.header.len,
                    data: packet.data.into(), // &[u8] 自动转换为 Cow
                };

                // 使用 PcapWriter::write_packet 写入数据包（自动处理 pcap 格式）
                match pcap_writer.write_packet(&pkt) {
                    Ok(_) => {
                        if packet_count % 100 == 0 {
                            eprintln!("[Windows抓包] 网卡 {} 已发送 {} 个包", device.name, packet_count);
                        }
                    }
                    Err(e) => {
                        eprintln!("[Windows抓包] 网卡 {} 写入包失败: {}", device.name, e);
                        // 重新连接
                        let new_stream = TcpStream::connect(&addr)
                            .map_err(|e| format!("重新连接失败: {}", e))?;
                        let header = PcapHeader::default();
                        pcap_writer = PcapWriter::with_header(new_stream, header)
                            .map_err(|e| format!("重新创建 PcapWriter 失败: {}", e))?;
                    }
                }
            }
            Err(pcap::Error::TimeoutExpired) => {
                continue;
            }
            Err(e) => {
                eprintln!("[Windows抓包] 网卡 {} 抓包错误: {}", device.name, e);
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
}

/// 抓包并发送到本地端口（在所有网卡上）
#[cfg(target_os = "windows")]
fn capture_and_send(filter: &str, target_port: u16) -> Result<(), String> {
    use pcap::Device;

    // 列出所有网卡
    let devices = Device::list().map_err(|e| format!("获取网卡列表失败: {}", e))?;
    eprintln!("[Windows抓包] 可用网卡:");
    for dev in &devices {
        eprintln!("[Windows抓包]   - {} ({})", dev.name, dev.desc.as_deref().unwrap_or(""));
    }

    if devices.is_empty() {
        return Err("没有可用的网卡".to_string());
    }

    // 只在实际的网络接口上抓包（跳过虚拟网卡）
    let real_devices: Vec<_> = devices.into_iter()
        .filter(|dev| {
            let desc = dev.desc.as_deref().unwrap_or("");
            // 只保留 Realtek 网卡（你的 WiFi 和以太网）
            desc.contains("Realtek") && !desc.contains("WAN Miniport") && !desc.contains("VMware") && !desc.contains("Bluetooth")
        })
        .collect();

    eprintln!("[Windows抓包] 选择实际网卡:");
    for dev in &real_devices {
        eprintln!("[Windows抓包]   - {} ({})", dev.name, dev.desc.as_deref().unwrap_or(""));
    }

    // 为每个实际网卡启动一个抓包线程
    for device in real_devices {
        let filter = filter.to_string();
        std::thread::spawn(move || {
            if let Err(e) = capture_on_device(device, &filter, target_port) {
                eprintln!("[Windows抓包] 抓包线程失败: {}", e);
            }
        });
    }

    Ok(())
}

/// 非 Windows 平台的空实现
#[cfg(not(target_os = "windows"))]
pub fn start_capture_by_window(_window_title: &str, _target_port: u16) -> Result<(), String> {
    Ok(())
}

/// 停止抓包（Windows 平台）
#[cfg(target_os = "windows")]
pub fn stop_capture() {
    eprintln!("[Windows抓包] 设置停止标志...");
    STOP_FLAG.store(true, Ordering::Relaxed);
}

/// 停止抓包（非 Windows 平台，空实现）
#[cfg(not(target_os = "windows"))]
pub fn stop_capture() {
    eprintln!("[Windows抓包] 非 Windows 平台，忽略停止抓包请求");
}
