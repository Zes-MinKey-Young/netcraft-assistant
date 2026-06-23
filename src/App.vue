<script lang="ts" setup>
import { reactive, ref, watch, onMounted } from "vue";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

// ---- 类型定义 ----
interface Config {
  keywords: string[];
  windowName?: string;
  rawDataFilePath?: string;
  noRepeat: boolean;
}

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
const messages = reactive<string[]>([]);

const addMessage = (message: string) => {
  messages.push(message);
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

// ---- API 调用 ----
const saveCfg = async () => {
  await invoke("save_config", { config: config.value });
};

const loadCfg = async () => {
  try {
    config.value = await invoke<Config>("get_config");
    kw.value = config.value.keywords.join(",");
    const status = await invoke<boolean>("get_status");
    on.value = status;
  } catch {
    config.value = { keywords: [], noRepeat: true };
  }
};

const toggleCapture = async () => {
  if (on.value) {
    await invoke("stop_capture");
    on.value = false;
  } else {
    await invoke("start_capture");
    on.value = true;
  }
};

// ---- 事件监听 ----
onMounted(async () => {
  await loadCfg();

  // 村庄消息
  await listen<{ village: string; message: string }>(
    "village-message",
    (event) => {
      setVillageMessage(event.payload.village, event.payload.message);
    }
  );

  // 关键词消息
  await listen<string>("seen-message", (event) => {
    addMessage(event.payload);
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
  <label>存储原始数据包于：</label>
  <input
    type="text"
    id="raw-data-path"
    v-model="config.rawDataFilePath"
  />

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
  >
    <template v-for="msg in messages" :key="msg">
      <div v-if="[...filter].every((s) => msg.includes(s))">{{ msg }}</div>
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
  </div>
  <div>PCAPdroid 连接端口 19000，点击"开始"后处理数据</div>
</template>
