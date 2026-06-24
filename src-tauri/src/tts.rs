use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, LazyLock, Mutex};
use std::thread;

use regex::Regex;

// ============================================================
// 中文数字转换（复刻 message.py chinese() / CHINESE_NUMS）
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

// ============================================================
// to_readable: 让 TTS 读出正确语义（复刻 message.py to_readable）
// ============================================================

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

/// 将游戏消息转换为适合 TTS 朗读的文本
/// 例: "371抗毁灭头" → "、三七幺抗毁灭头、"
pub fn to_readable(nickname: &str, text: &str) -> String {
    let mut s = text.to_lowercase();
    s = s.replace(' ', "、");
    s = s.replace("4399", &chinese_num("4399"));

    // (t3-9){2,6} → t3、t4、t5 ...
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

    // 护甲格式: 123抗毁灭头 → 、幺二三抗毁灭头、
    s = ARMOR_RE
        .replace_all(&s, |caps: &fancy_regex::Captures| {
            let num_part = caps.get(1).map_or("", |m| m.as_str());
            let shang = caps.get(2).map_or("", |m| m.as_str());
            let affix = caps.get(3).map_or("", |m| m.as_str());
            let name = caps.get(4).map_or("", |m| m.as_str());
            format!("、{}{}{}{}、", chinese_num(num_part), shang, affix, name)
        })
        .to_string();

    // <emoji> → 、emoji、
    s = EMOJI_RE.replace_all(&s, "、$1emoji、").to_string();

    s = s.replace("同行", "同杭");

    format!("{} 说 {}", nickname, s)
}

// ============================================================
// TTS 引擎 + 语音队列（跨平台，tts crate 自动选择后端）
// ============================================================

pub struct TtsEngine {
    queue: Arc<Mutex<VecDeque<String>>>,
    condvar: Arc<Condvar>,
    _worker: Option<thread::JoinHandle<()>>,
}

impl TtsEngine {
    pub fn new() -> Self {
        let queue = Arc::new(Mutex::new(VecDeque::new()));
        let condvar = Arc::new(Condvar::new());

        // 非 Android 平台：启动 TTS 工作线程
        #[cfg(not(target_os = "android"))]
        let _worker = Some({
            let q = queue.clone();
            let cv = condvar.clone();
            thread::spawn(move || {
                match tts::Tts::default() {
                    Ok(mut tts) => {
                        println!("[TTS] Worker started");
                        loop {
                            let text = {
                                let mut guard = q.lock().unwrap();
                                loop {
                                    match guard.pop_front() {
                                        Some(t) => break t,
                                        None => {
                                            guard = cv.wait(guard).unwrap();
                                        }
                                    }
                                }
                            };

                            if let Err(e) = tts.speak(&text, false) {
                                eprintln!("[TTS] speak error: {}", e);
                            }

                            while tts.is_speaking().unwrap_or(false) {
                                thread::sleep(std::time::Duration::from_millis(150));
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("[TTS] Worker init failed: {} - TTS disabled", e);
                    }
                }
            })
        });

        // Android 平台：不启动 TTS，tts crate 不支持 Android
        #[cfg(target_os = "android")]
        let _worker: Option<thread::JoinHandle<()>> = None;

        TtsEngine {
            queue,
            condvar,
            _worker,
        }
    }

    /// 加入语音队列，不打断当前播放
    pub fn speak(&self, text: &str) {
        let mut q = self.queue.lock().unwrap();
        // 队列积压过多时丢弃最旧的（积压的语音追不上实时消息）
        if q.len() >= 5 {
            q.pop_front();
        }
        q.push_back(text.to_string());
        self.condvar.notify_one();
    }

    /// 清空语音队列（停止采集时调用）
    pub fn clear(&self) {
        let mut q = self.queue.lock().unwrap();
        q.clear();
    }
}
