<script lang="ts" setup>
import { reactive, ref, watch, onMounted, computed, nextTick } from "vue";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

// ---- 类型定义 ----
interface Config {
  keywords: string[];
  windowName?: string;
  noRepeat: boolean;
}

const LS_KEY = "netcraft_config";

// ---- 检测操作系统 ----
const isWindows = ref(false);

// ---- 复刻 isIdentical ----
const isIdentical = (a: string, b: string) => {
  if (a.length > 10 && b.length > 10) {
    const l = Math.min(a.length, b.length);
    return a.slice(0, l - 4) === b.slice(0, l - 4);
  } else {
    return a === b;
  }
};

// ---- 响应式状态 ----
const on = ref(false);
const config = ref<Config>({ keywords: [], noRepeat: true });

// 村庄交易消息 (同 window.setVillageMessage)
const villages = reactive(new Map<string, string[]>());

const setVillageMessage = (village: string, message: string) => {
  if (!villages.has(village)) {
    villages.set(village, [message]);
    return;
  }
  const msgs = villages.get(village)!;
  if (msgs.some((m) => isIdentical(m, message))) return;
  msgs.push(message);
};

// 匹配的关键词消息 (同 window.addMessage)
// 现在每条消息是一个对象，包含文本和多次出现的时间戳
interface MessageEntry {
  text: string;
  timestamps: number[]; // 所有出现的时间戳（秒），去重交给前端
}

const messages = reactive<MessageEntry[]>([]);

const addMessage = (text: string, timestamp: number) => {
  // 查找是否已存在相同的消息（isIdentical 逻辑）
  const existing = messages.find((m) => isIdentical(m.text, text));
  if (existing) {
    // 重复消息，追加时间戳
    existing.timestamps.push(timestamp);
  } else {
    // 新消息，创建新条目
    messages.push({ text, timestamps: [timestamp] });
  }
  scrollToBottom();
};

// 按最早时间排序的消息列表
const sortedMessages = computed(() => {
  return [...new Set(messages)].sort((a, b) => a.timestamps[a.timestamps.length - 1] - b.timestamps[b.timestamps.length - 1]);
});

// 格式化时间戳为 HH:MM:SS
const formatTime = (ts: number) => {
  const d = new Date(ts * 1000);
  return d.toLocaleTimeString("zh-CN", { hour12: false });
};

// 获取最近 N 次时间戳
const recentTimestamps = (timestamps: number[], n: number) => {
  return [...timestamps].sort((a, b) => a - b).slice(0, n);
};

// 过滤关键词
const filter = reactive(new Set<string>());

// 关键词输入框
const kw = ref("");
watch(kw, (newVal) => {
  config.value.keywords = newVal
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
});

// 过滤输入框
const ft = ref("");
watch(ft, (newVal) => {
  filter.clear();
  newVal
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .forEach((s) => filter.add(s));
});

// 消息显示区域的 ref，用于自动滚动
const seenMessagesRef = ref<HTMLElement | null>(null);

const scrollToBottom = () => {
  nextTick(() => {
    if (seenMessagesRef.value) {
      seenMessagesRef.value.scrollTop = seenMessagesRef.value.scrollHeight;
    }
  });
};

// ---- Windows 抓包控制 ----
const windowsCaptureOn = ref(false);

const toggleWindowsCapture = async () => {
  if (windowsCaptureOn.value) {
    await invoke("stop_windows_capture");
    windowsCaptureOn.value = false;
  } else {
    await invoke("start_windows_capture");
    windowsCaptureOn.value = true;
  }
};

// ---- API 调用 ----
const saveCfg = () => {
  localStorage.setItem(LS_KEY, JSON.stringify(config.value));
};

const loadCfg = () => {
  try {
    const raw = localStorage.getItem(LS_KEY);
    if (raw) {
      config.value = JSON.parse(raw);
      kw.value = config.value.keywords.join(",");
    }
  } catch {
    config.value = { keywords: [], noRepeat: true };
  }
};

const toggleCapture = async () => {
  if (on.value) {
    await invoke("stop_capture");
    on.value = false;
  } else {
    await invoke("start_capture", { config: config.value });
    on.value = true;
  }
};

// ---- 事件监听 ----
onMounted(async () => {
  // 检测操作系统
  const platformName = await invoke<string>("get_platform");
  console.log("[App] Platform:", platformName);
  isWindows.value = platformName === "windows";
  
  await loadCfg();

  // 村庄消息
  await listen<{ village: string; message: string }>(
    "village-message",
    (event) => {
      setVillageMessage(event.payload.village, event.payload.message);
    }
  );

  // 关键词消息（新格式：{ text, timestamp }）
  await listen<{ text: string; timestamp: number }>("seen-message", (event) => {
    addMessage(event.payload.text, event.payload.timestamp);
  });

  // 服务器状态
  await listen<string>("server-status", (event) => {
    console.log("[Server]", event.payload);
  });
});
</script>

<style lang="less">
body,
html {
  margin: 0;
  padding: 0;
  font-size: large;
}

#app {
  display: grid;
  grid-template-columns: auto 1fr;
  padding: 1em;
  gap: 2em;
}

.whole-line {
  grid-column: 1 / 3;
}

#seen-messages {
  overflow-y: scroll;
}

#villages {
  height: 10em;
  overflow-y: scroll;
  li li {
    padding-left: 1em;
  }
}
</style>

<template>
  <label>监听世界消息关键词</label>
  <input
    id="keywords"
    type="text"
    v-model="kw"
    placeholder="多个关键词以半角逗号隔开"
  />

  <label>过滤关键词</label>
  <input
    id="filter"
    type="text"
    v-model="ft"
    placeholder="多个关键词以半角逗号隔开"
  />

  <label>不要朗读本次运行已读过的消息</label>
  <input id="no-repeat" type="checkbox" v-model="config.noRepeat" />

  <div
    class="whole-line"
    id="seen-messages"
    style="height: 8em; white-space: pre-wrap"
    ref="seenMessagesRef"
  >
    <template v-for="msg in sortedMessages" :key="msg.timestamps[0]">
      <div v-if="[...filter].every((s) => msg.text.includes(s))">
        {{ msg.text }}
        <span style="color: #888; font-size: 0.85em">
          ({{ recentTimestamps(msg.timestamps, 3).map(formatTime).join(", ") }})
        </span>
      </div>
    </template>
  </div>

  <ul class="whole-line" id="villages">
    <template v-for="[village, msgs] in villages" :key="village">
      <li>{{ village }}
      <ul>
        <template v-for="msg in msgs" :key="msg">
          <li>{{ msg }}</li>
        </template>
      </ul>
      </li>
    </template>
  </ul>

  <div class="whole-line">
    <button id="save-btn" @click="saveCfg">保存配置</button>
    <button
      id="listener-btn"
      @click="toggleCapture"
    >
      {{ on ? "停止" : "开始" }}
    </button>
    <!-- Windows 抓包按钮 -->
    <button
      v-if="isWindows"
      id="windows-capture-btn"
      @click="toggleWindowsCapture"
      :style="{ backgroundColor: windowsCaptureOn ? '#f44336' : '#4CAF50' }"
    >
      {{ windowsCaptureOn ? "停止抓包" : "开始抓包" }}
    </button>
  </div>
  <div class="whole-line">
    Windows奶块：点击“开始抓包”，然后再点击“开始”（在此之前先配置好监听关键词）
    安卓奶块：PCAPdroid 连接端口 19000，点击"开始"后处理数据
  </div>
  <div class="whole-line" v-if="isWindows">Windows 抓包功能已启用</div>
</template>
