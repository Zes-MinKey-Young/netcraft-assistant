use std::sync::{Arc, Mutex};
use once_cell::sync::Lazy;

/// 全局 TTS 引擎（延迟初始化）
static TTS_ENGINE: Lazy<Arc<Mutex<Option<tts::Tts>>>> = 
    Lazy::new(|| Arc::new(Mutex::new(None)));

/// 初始化 TTS 引擎（必须在主线程调用，如 setup 中）
/// 返回 true 如果初始化成功
pub fn init_tts() -> bool {
    // Android 上 TTS 初始化可能 panic，需要捕获
    let result = std::panic::catch_unwind(|| {
        tts::Tts::default()
    });
    
    match result {
        Ok(Ok(tts)) => {
            let mut engine = TTS_ENGINE.lock().unwrap();
            *engine = Some(tts);
            eprintln!("[TTS] 初始化成功");
            true
        }
        Ok(Err(e)) => {
            eprintln!("[TTS] 初始化失败: {}", e);
            false
        }
        Err(_) => {
            eprintln!("[TTS] 初始化时发生 panic（可能是 Android 上没有安装 TTS 数据）");
            false
        }
    }
}

/// 播放文本（非阻塞）
pub fn speak(text: &str) -> Result<(), String> {
    let mut engine = TTS_ENGINE.lock().unwrap();
    
    if let Some(ref mut tts) = *engine {
        tts.speak(text.to_string(), false)
            .map_err(|e| format!("TTS 播放失败: {}", e))?;
        Ok(())
    } else {
        Err("TTS 未初始化".to_string())
    }
}

/// 检查 TTS 是否可用
pub fn is_available() -> bool {
    TTS_ENGINE.lock().unwrap().is_some()
}
