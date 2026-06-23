import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

// -- Packet info interface (matches Rust PacketInfo struct) --
interface PacketInfo {
  source: string;
  timestamp_sec: number;
  timestamp_usec: number;
  length: number;
  src_ip: string | null;
  dst_ip: string | null;
  src_port: number | null;
  dst_port: number | null;
  protocol: string | null;
  raw_size: number;
}

let greetInputEl: HTMLInputElement | null;
let greetMsgEl: HTMLElement | null;
let statusEl: HTMLElement | null;
let packetTableBody: HTMLElement | null;
let packetCountEl: HTMLElement | null;
let packetCount = 0;
const MAX_ROWS = 200; // 最多保留 200 行

async function greet() {
  if (greetMsgEl && greetInputEl) {
    greetMsgEl.textContent = await invoke("greet", {
      name: greetInputEl.value,
    });
  }
}

function formatTimestamp(sec: number, usec: number): string {
  const d = new Date(sec * 1000 + usec / 1000);
  return d.toLocaleTimeString() + "." + String(usec).padStart(6, "0").slice(0, 3);
}

function addPacketRow(packet: PacketInfo) {
  if (!packetTableBody || !packetCountEl) return;

  packetCount++;
  packetCountEl.textContent = `Packets: ${packetCount}`;

  const row = document.createElement("tr");

  row.innerHTML = `
    <td>${formatTimestamp(packet.timestamp_sec, packet.timestamp_usec)}</td>
    <td>${packet.protocol ?? "-"}</td>
    <td>${packet.src_ip ?? "-"}:${packet.src_port ?? "-"}</td>
    <td>${packet.dst_ip ?? "-"}:${packet.dst_port ?? "-"}</td>
    <td>${packet.length}</td>
    <td>${packet.source}</td>
  `;

  packetTableBody.prepend(row);

  // 限制最大行数
  while (packetTableBody.children.length > MAX_ROWS) {
    packetTableBody.lastChild?.remove();
  }
}

async function initPcapListener() {
  // 监听 PCAP 包事件
  await listen<PacketInfo>("pcap-packet", (event) => {
    addPacketRow(event.payload);
  });

  // 监听服务器状态事件
  await listen<string>("server-status", (event) => {
    if (statusEl) {
      statusEl.textContent = event.payload;
    }
  });
}

window.addEventListener("DOMContentLoaded", () => {
  greetInputEl = document.querySelector("#greet-input");
  greetMsgEl = document.querySelector("#greet-msg");
  statusEl = document.querySelector("#server-status");
  packetTableBody = document.querySelector("#packet-table tbody");
  packetCountEl = document.querySelector("#packet-count");

  document.querySelector("#greet-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    greet();
  });

  initPcapListener();
});
