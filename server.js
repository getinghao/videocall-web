const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const https = require('https');
const WebSocket = require('ws');
const { WebSocketServer } = WebSocket;
const { execFile } = require('child_process');

const PORT = process.env.PORT || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const PASSWORD = process.env.VC_PASSWORD || ''; // 空 = 不启用密码（本地开发）
// 单房间密码覆盖（房间号按 trim+大写 规则匹配）：123 已泄漏 → 专用密码；其余房间仍用全局 VC_PASSWORD
// 例：VC_ROOM_PASS='{"ROOM-A":"pass-a","ROOM-B":"pass-b"}'
const ROOM_PASS = (() => { try { return JSON.parse(process.env.VC_ROOM_PASS || '{}'); } catch { return {}; } })();
const MAX_ONLINE = parseInt(process.env.VC_MAX_ONLINE || '6', 10); // 自用服务全线上限（两台各自统计本地+桥接代理）
function checkPass(roomName, pass) {
  const room = String(roomName || '').trim().toUpperCase().slice(0, 12);
  const expect = Object.prototype.hasOwnProperty.call(ROOM_PASS, room) ? ROOM_PASS[room] : PASSWORD;
  return !expect || safeEq(pass || '', expect); // R2/M-B：常数时间比较
}
const ROOT = path.join(__dirname, 'public');
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png; charset=utf-8',
  '.ico': 'image/x-icon',
  '.wasm': 'application/wasm' // wasm 必须此 MIME，否则 instantiateStreaming 失败
};

// ---------- 统一房间 ----------
// rooms: Map<roomName, Map<clientId, {name, kind:'ws'|'poll', ws?, queue?, ts?}>>
const rooms = new Map();

function memberSend(m, msg) {
  if (m.kind === 'ws') {
    if (m.ws.readyState === 1) m.ws.send(JSON.stringify(msg));
  } else if (m.kind === 'remote') {
    bridgeSend({ t: 'deliver', room: m.room, to: m.id, msg }); // 联邦：显式带目标 id（sub/peer-* 等广播消息本身无 to 字段）
  } else {
    m.queue.push(msg);
    m.ts = Date.now();
  }
}

// 房间命名空间：主站(印尼)与英文站同名房间互不相通；site 缺省 'id'（兼容未升级的旧客户端）
// 超长直接拒绝而非截断（2026-12-07 安全加固：截断会让前 12 字符相同的不同房间共享同一 SFU 媒体频道）
function roomKey(site, roomName) {
  const raw = String(roomName || '').trim().toUpperCase();
  if (raw.length > 12) return '';
  if (!raw) return '';
  return (site === 'en' ? 'en:' : 'id:') + raw;
}

// 邀请短时令牌（2026-12-09 业主：分享链接免密进房，1 小时失效）：【无状态自校验】——
// token = base64url(房间键 . 过期毫秒 . HMAC(BRIDGE_SECRET))，两台服务器用同一个 BRIDGE_SECRET 签名，
// 谁铸的令牌对方都能验（分享链接固定走新加坡机、房主可能在上海机，必须跨机可验，故不能用单机内存 Map）。
// 令牌只证明"授权进这个房间"，不含也不暴露密码。1 小时内可重复用。
// R2/C2 修复（12-10）：去掉 'invite-dev-secret' 源码公开兜底——漏配 BRIDGE_SECRET 时旧逻辑等于任何人可伪造免密令牌。
// 现在缺失即禁用邀请功能（铸票返回 null、验票恒 false），宁缺勿漏。
const INVITE_SECRET = process.env.BRIDGE_SECRET || '';
if (!INVITE_SECRET) console.warn('[SECURITY] BRIDGE_SECRET 未配置：邀请令牌功能已禁用');
function mintInvite(rk) {
  if (!INVITE_SECRET) return null;
  const exp = Date.now() + 86400000; // 24h（12-11 业主定：个人自用，1h 太短朋友隔天打不开；令牌绑房间号无状态可跨机验）
  const payload = rk + '.' + exp;
  const sig = crypto.createHmac('sha256', INVITE_SECRET).update(payload).digest('hex').slice(0, 32);
  return Buffer.from(payload + '.' + sig).toString('base64url');
}
function checkInvite(token, rk) {
  try {
    if (!INVITE_SECRET) return false;
    const parts = Buffer.from(String(token), 'base64url').toString('utf8').split('.');
    if (parts.length !== 3) return false;
    const [prk, pexp, psig] = parts;
    const exp = parseInt(pexp, 10);
    if (!exp || Date.now() > exp || prk !== rk) return false;
    const sig = crypto.createHmac('sha256', INVITE_SECRET).update(prk + '.' + pexp).digest('hex').slice(0, 32);
    return safeEq(sig, psig); // R2/M-B：常数时间比较
  } catch { return false; }
}
// R2/M-B 修复（12-10）：口令/HMAC 改常数时间比较（先判长度——长度泄漏可接受，逐字节提前返回不可）
function safeEq(a, b) {
  const ba = Buffer.from(String(a)), bb = Buffer.from(String(b));
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}
// 房主机制（2026-12-09）：每房间第一个进房者=房主；房主离开且房内还有其他人 → 通知客人 + 2 分钟解散定时器；
// 房主按 昵称+指纹 认出重进则取消；超时 → 通知所有客人"房主已离开"并解散房间。
const roomMeta = new Map(); // rk -> {hostId, hostKey, goneAt, timer, bornAt}
const HOST_DISSOLVE_MS = 120000;
// 房间实例最长存活 1 小时（12-10 业主定，防攻击）：脚本客户端可无限重连/心跳把房间永久占住，
// 到点强制解散（成员收到 room-dissolve reason=maxage 回大厅；想继续=重新建房，计时重新开始）。env VC_ROOM_MAX_MS 可调。
const ROOM_MAX_MS = parseInt(process.env.VC_ROOM_MAX_MS || '3600000', 10);

// 密码校验由调用方负责（ws 走 auth 消息，poll 在 join 处校验）
function joinRoom(kind, extra, roomName, name, lang, dst, site, fp, rtcPref) {
  const room = roomKey(site, roomName);
  if (!room) return { error: 'noroom' };
  // 自用容量闸（2026-12-07 业主定）：全服务同时在线（含对端桥接代理）≥ VC_MAX_ONLINE(默认6) 拒绝新进房；
  // 同昵称+同指纹的重连豁免（稍后 dedupe 会踢旧成员，净增为 0，不能把自己锁在门外）
  let total = 0; for (const ps of rooms.values()) total += ps.size;
  if (total >= MAX_ONLINE) {
    let reconnect = false;
    const nm = String(name || '').trim().slice(0, 24), fp2 = String(fp || '').slice(0, 40);
    // 12-10 容量闸豁免修复（业主实测抓出：旧版扫所有房间→同名+同指纹连开新房每个都判"重连"放行，6 人闸被冲到 8）：
    // 只查本次 join 的目标房间（与 dedupe 同域）——本房有同名旧连接时 dedupe 马上踢掉它，净增为 0，豁免才成立；
    // 跨房同指纹=新人占名额。知道口令者也开不出第 MAX_ONLINE+1 个连接。
    if (nm && nm !== '访客' && fp2) { const ps0 = rooms.get(room); if (ps0) for (const om of ps0.values()) { if (om.name === nm && om.fp === fp2) { reconnect = true; break; } } }
    if (!reconnect) { console.log(`[full] 拒绝进房 ${room} "${name}"（在线 ${total}）`); return { error: 'full' }; }
  }
  let peers = rooms.get(room);
  if (!peers) { peers = new Map(); rooms.set(room, peers); }
  const clientId = (kind === 'poll' ? 'p' : '') + Math.random().toString(36).slice(2, 10);
  const ml = ['id', 'en', 'vi'].includes(lang) ? lang : 'zh';
  // 译文目标语言：客户端按站点显式声明（主站 zh→id/id→zh；英文站 zh→en/en→zh）；缺省按主站规则兼容旧客户端
  const md = ['id', 'en', 'zh'].includes(dst) ? dst : (ml === 'id' || ml === 'en' ? 'zh' : 'id');
  const member = { id: clientId, lang: ml, dst: md, site: site === 'en' ? 'en' : 'id', rtcPref: rtcPref === 'volc' ? 'volc' : '', name: String(name || '').trim().slice(0, 24) || '访客', fp: String(fp || '').slice(0, 40), kind, ts: Date.now(), dead: false, ...extra };
  // SFU 数字 uid：由 clientId 派生（同房间唯一），跨机成员靠它把远端流映射回画面格子
  let nh = 0; for (const ch of clientId) nh = (nh * 31 + ch.charCodeAt(0)) >>> 0;
  member.nuid = (nh % 2000000000) + 1;
  // 安全加固（2026-12-07 渗透测试 H1/H3）：每成员随机会话密钥——轮询 send/fetch/leave 必须带 stk；
  // RTC token 必须带 ntk（并绑定成员自己的 nuid 签发）。此前轮询"知道 clientId 即可冒名/窥听/踢人"、token 接口零鉴权
  member.stk = crypto.randomBytes(12).toString('hex');
  member.ntk = crypto.randomBytes(8).toString('hex');
  member.lastAct = Date.now(); // ③ app 级心跳时间戳（冻结僵尸检测基准）
  // 同房间+同昵称+同浏览器指纹 = 同一人重连：先踢掉旧成员（断线重连的"幽灵"会叠加画面格子、多套 PC 抢媒体）。
  // 必须校验 fp——只按昵称去重会误伤"两台设备起同名"的真实用户（2026-12-06 实锤）；无 fp 的旧客户端不参与去重
  if (member.name !== '访客' && member.fp) {
    for (const [oid, om] of peers) {
      if (oid !== clientId && om.name === member.name && om.fp === member.fp) {
        console.log(`[dedupe] ${room} "${member.name}" 踢旧成员 ${oid}(${om.kind})`);
        if (om.iat) om.iat.close();
        if (om.iatIdle) clearInterval(om.iatIdle);
        peers.delete(oid);
        for (const m of peers.values()) memberSend(m, { type: 'peer-left', id: oid });
        bridgeSend({ t: 'member-leave', room, id: oid }); // ★ 跨机也删旧代理，否则对端留重复格子（重连换 clientId 时旧代理不清=两个同名）
        break;
      }
    }
  }
  const others = [...peers.keys()];
  peers.set(clientId, member);
  // 房主机制：房间第一个成员=房主；房主离开后按 昵称+指纹 认出重进则复位并取消解散
  {
    const myKey = member.fp || ('id:' + clientId); // 房主只认设备指纹（换昵称重进仍是房主）；无指纹的旧客户端退回 clientId（不会误配他人）
    let meta = roomMeta.get(room);
    if (!meta) { meta = { hostId: clientId, hostKey: myKey, goneAt: 0, timer: null, bornAt: Date.now() }; roomMeta.set(room, meta); member.isHost = true; bridgeSend({ t: 'host-claim', room, hostKey: myKey, bornAt: meta.bornAt }); } // 12-10 修复：本机选出房主立刻桥报对端——否则访客经分享链接进对端机时会被对端误选成"房主"，其退出触发假 host-left
    else if (meta.goneAt && myKey === meta.hostKey) { // 房主回来了
      meta.hostId = clientId; meta.goneAt = 0; if (meta.timer) { clearTimeout(meta.timer); meta.timer = null; }
      member.isHost = true;
      for (const m of peers.values()) if (m.id !== clientId && isReal(m)) memberSend(m, { type: 'host-back' });
      bridgeSend({ t: 'host-event', room, event: 'host-back' }); // 跨机通知对端朋友"房主回来了"
      console.log(`[host-back] ${room} "${member.name}" 房主重进，取消解散`);
    } else { member.isHost = false; }
  }
  for (const id of others) { const om = peers.get(id); if (isReal(om)) memberSend(om, { type: 'peer-joined', id: clientId, name: member.name, nuid: member.nuid }); } // 远端代理由桥的 member-join 路径通知，避免重复
  console.log(`[join:${kind}] ${room} ${clientId} "${member.name}" 当前 ${peers.size} 人`);
  bridgeSend({ t: 'member-join', room, member: { id: clientId, name: member.name, nuid: member.nuid, lang: member.lang } }); // 联邦：通知对端（lang 必带：英文站"中文→对方所选"跨机判定依赖代理 lang）
  // 火山：全局 env 开启（RTC_ENGINE=volc）或本成员会话带 ?rtc=volc（测试入口，双方需一致）
  const volcOn = !!(VOLC.appId && VOLC.appKey) && (RTC_ENGINE === 'volc' || rtcPref === 'volc');
  return { room, clientId, member, peers: others.map((id) => ({ id, name: peers.get(id).name, nuid: peers.get(id).nuid })), rtc: volcOn ? { engine: 'volc', room: room.replace(':', '-') } : null };
}

function relay(room, from, to, data) {
  const peers = rooms.get(room);
  if (!peers) return;
  const src = peers.get(from);
  const dst = peers.get(to);
  if (src && dst) memberSend(dst, { ...data, from, name: src.name });
}

function leaveRoom(room, clientId) {
  const peers = rooms.get(room);
  if (!peers) return;
  const m = peers.get(clientId);
  if (m && m.kind === 'remote') return; // 远端代理只由桥的 member-leave 清理，防止回声
  if (m) { if (m.iat) m.iat.close(); if (m.iatIdle) clearInterval(m.iatIdle); }
  peers.delete(clientId);
  for (const m of peers.values()) if (isReal(m)) memberSend(m, { type: 'peer-left', id: clientId }); // 代理由 member-leave 路径清理
  // 房主离开处理：房间空了→清元数据；还有客人→通知 host-left + 起 2 分钟解散定时器（房主重进会在 joinRoom 取消）
  {
    const meta = roomMeta.get(room);
    if (meta && meta.hostId === clientId) {
      if (!peers.size) { if (meta.timer) clearTimeout(meta.timer); roomMeta.delete(room); }
      else {
        meta.hostId = null; meta.goneAt = Date.now();
        for (const mm of peers.values()) if (isReal(mm)) memberSend(mm, { type: 'host-left', ms: HOST_DISSOLVE_MS });
        bridgeSend({ t: 'host-event', room, event: 'host-left', ms: HOST_DISSOLVE_MS }); // 跨机通知对端朋友
        if (meta.timer) clearTimeout(meta.timer);
        meta.timer = setTimeout(() => {
          console.log(`[dissolve] ${room} 房主 ${Math.round(HOST_DISSOLVE_MS / 1000)}s 未回，解散房间`);
          for (const mm of [...peers.values()]) if (isReal(mm)) { try { memberSend(mm, { type: 'room-dissolve' }); } catch {} }
          bridgeSend({ t: 'host-event', room, event: 'room-dissolve' }); // 跨机通知对端朋友回大厅
          peers.clear(); rooms.delete(room); roomMeta.delete(room);
        }, HOST_DISSOLVE_MS);
        if (meta.timer.unref) meta.timer.unref();
      }
    } else if (meta && !peers.size) { if (meta.timer) clearTimeout(meta.timer); roomMeta.delete(room); }
  }
  if (!peers.size) rooms.delete(room);
  bridgeSend({ t: 'member-leave', room, id: clientId }); // 联邦：通知对端
  console.log(`[leave] ${room} ${clientId}`);
}

// 轮询成员掉线清理（长轮询每 ~20s 刷新 ts，60s 无活动视为离开）
setInterval(() => {
  const now = Date.now();
  for (const [room, peers] of rooms) {
    for (const [id, m] of peers) {
      if (m.kind === 'poll' && now - m.ts > 60000) {
        peers.delete(id);
        for (const o of peers.values()) if (isReal(o)) memberSend(o, { type: 'peer-left', id });
        bridgeSend({ t: 'member-leave', room, id });
        console.log(`[timeout] ${room} ${id}`);
      }
    }
    if (!peers.size) rooms.delete(room);
  }
}, 15000).unref();

// ws 心跳探活：25s ping 一次，两次无 pong 判定为静默掉线（锁屏/断网/杀进程），
// terminate 触发 close → leaveRoom → 广播 peer-left，避免其他端残留僵尸画面
setInterval(() => {
  for (const [room, peers] of rooms) {
    for (const [id, m] of peers) {
      if (m.kind !== 'ws') continue;
      if (m.dead) {
        console.log(`[heartbeat-lost] ${room} ${id}`);
        try { m.ws.terminate(); } catch {}
        continue;
      }
      m.dead = true;
      m._pt = Date.now(); // 时延记录：pong 回来即 RTT（见 ws.on('pong')）
      try { m.ws.ping(); } catch { m.dead = false; }
    }
  }
}, 25000).unref();

// ③ 冻结僵尸服务端踢除（2026-12-08 业主）：WS 仍自动 pong（浏览器网络栈）但 app 级心跳 act 超时=页面被系统冻结，
// 客户端看门狗跑不了 → 调火山 OpenAPI KickUser 强制移出房间停止在房计费。仅对 volc 成员、且配了 VOLC_AK/SK 才生效。
setInterval(async () => {
  if (!VOLC.ak || !VOLC.sk) return;
  const now = Date.now();
  for (const [room, peers] of rooms) {
    for (const [id, m] of [...peers]) {
      if (m.kind !== 'ws') continue;
      if (!(RTC_ENGINE === 'volc' || m.rtcPref === 'volc')) continue; // 只处理走火山的成员
      if (now - (m.lastAct || m.ts) <= VOLC_KICK_MS) continue;
      const volcRoom = room.replace(':', '-');
      console.log(`[volc-kick] ${room} ${id} act 超时 ${Math.round((now - (m.lastAct || m.ts)) / 1000)}s → KickUser ${volcRoom}/${m.nuid}`);
      const r = await volcKickUser(volcRoom, String(m.nuid));
      const kickOk = r && r.status === 200 && !/Error/.test(r.body || '');
      console.log(`[volc-kick-res] ok=${kickOk} ${JSON.stringify(r).slice(0, 160)}`);
      if (kickOk) { // 只有确认真踢出火山房才清我们这边的状态；失败则保留成员，下轮重试（避免踢失败却丢了后续重试的把手）
        try { memberSend(m, { type: 'force-leave' }); } catch {}
        leaveRoom(room, id);
        try { m.ws.terminate(); } catch {}
      }
    }
  }
}, 30000).unref();

// 房间最大存活扫描（12-10 防攻击）：每 30s 检查，实例年龄超 ROOM_MAX_MS → 强制解散（本机成员 + 跨机桥通知）
setInterval(() => {
  const now = Date.now();
  for (const [room, meta] of roomMeta) if (!rooms.has(room) && !meta.timer) roomMeta.delete(room); // 孤儿元数据回收（host-claim 建了记录但客人没来/走光）
  for (const [room, peers] of rooms) {
    const meta = roomMeta.get(room);
    if (!meta) continue;
    if (!meta.bornAt) { meta.bornAt = now; continue; } // 部署前建的老房间：从本次启动重新起算（宽限一个完整周期）
    if (now - meta.bornAt <= ROOM_MAX_MS) continue;
    console.log(`[dissolve] ${room} 房间实例满 ${Math.round(ROOM_MAX_MS / 60000)} 分钟，强制解散（防挂机占用）`);
    for (const mm of [...peers.values()]) if (isReal(mm)) { try { memberSend(mm, { type: 'room-dissolve', reason: 'maxage' }); } catch {} }
    bridgeSend({ t: 'host-event', room, event: 'room-dissolve', reason: 'maxage' });
    peers.clear(); rooms.delete(room);
    if (meta.timer) clearTimeout(meta.timer);
    roomMeta.delete(room);
  }
}, 30000).unref();

// ---------- 服务器联邦桥（上海 <-> 新加坡，房间跨机互通） ----------
// 新加坡机（BRIDGE_URL 侧）主动拨到上海机（BRIDGE_SECRET 接受侧）；链路断开时两机各自本地通话不受影响，
// 恢复后双方互报成员自动重同步。媒体仍走双方 P2P/各自 TURN，桥只转发信令与字幕。
const BRIDGE_SECRET = process.env.BRIDGE_SECRET || '';
const BRIDGE_URL = process.env.BRIDGE_URL || '';
const SERVER_ID = process.env.SERVER_ID || 'sh';
let bridge = null;
const isReal = (m) => m.kind === 'ws' || m.kind === 'poll';
function bridgeSend(o) { if (bridge && bridge.readyState === 1) { try { bridge.send(JSON.stringify(o)); } catch {} } }
function addRemote(room, info) {
  let peers = rooms.get(room);
  if (!peers) { peers = new Map(); rooms.set(room, peers); }
  if (peers.has(info.id)) return false;
  peers.set(info.id, { id: info.id, name: info.name, lang: ['id', 'en', 'zh', 'vi'].includes(info.lang) ? info.lang : 'zh', dst: 'zh', nuid: info.nuid || 0, kind: 'remote', room, ts: Date.now(), dead: false });
  return true;
}
function dropRemote(room, id, notify = true) {
  const peers = rooms.get(room);
  if (!peers || !peers.has(id)) return;
  peers.delete(id);
  if (notify) for (const o of peers.values()) if (isReal(o)) memberSend(o, { type: 'peer-left', id });
  if (!peers.size) rooms.delete(room);
}
function bridgeResync() { // 链路建立后上报本地全部真实成员（两端各自调用，addRemote 幂等；resync 标记决定发起方规则）
  for (const [room, peers] of rooms) {
    for (const m of peers.values())
      if (isReal(m)) bridgeSend({ t: 'member-join', room, resync: true, member: { id: m.id, name: m.name, nuid: m.nuid, lang: m.lang } });
    const meta = roomMeta.get(room); // 房主声明也补发（桥建立前已开房的情况，对端据此不再误选房主）
    if (meta && meta.hostId) bridgeSend({ t: 'host-claim', room, hostKey: meta.hostKey, bornAt: meta.bornAt });
  }
}
function bridgeDown() {
  if (bridge) { bridge = null; console.log('[bridge] down，清除远端代理成员'); }
  for (const [room, peers] of [...rooms]) {
    for (const [id, m] of [...peers]) if (m.kind === 'remote') dropRemote(room, id);
    if (!peers.size) rooms.delete(room);
  }
}
// ---------- 云端对话历史（2026-12-07 业主定：翻译对话存服务器，换设备/清缓存也能恢复） ----------
// 每房间保留最近 200 条定句（下发时截 100），内存 + data/history.json 落盘（4s 防抖 + 退出刷盘），30 天无活动的房间自动清。
// 双机各自收敛：说话节点在 sendSub 处记一条，听者节点在桥 deliver 处记一条（同 mid 去重），两边内容一致
const hist = new Map(); let histSeq = 0; let histTimer = null;
const HIST_FILE = path.join(__dirname, 'data', 'history.json');
function histFlush() {
  histTimer = null;
  try { fs.mkdirSync(path.dirname(HIST_FILE), { recursive: true }); fs.writeFileSync(HIST_FILE, JSON.stringify(Object.fromEntries(hist))); } catch (e) { console.log('[hist] 落盘失败 ' + e.message); }
}
function histSaveSoon() { if (!histTimer) histTimer = setTimeout(histFlush, 4000); }
function histAdd(room, m) {
  if (!room || !m || !m.text) return;
  let arr = hist.get(room); if (!arr) { arr = []; hist.set(room, arr); }
  const last = arr[arr.length - 1];
  if (last && last.mid === m.mid) return; // 同一定句发给多个成员/桥重投，只记一次
  // R2/M-A（12-10 业主定：历史按设备指纹归属）：p=本句在场成员指纹集。回放只发给 p 含自己 fp 的设备
  // → 房间号被复用/新人知道口令也看不到上一场对话；当事双方各自仍见完整双人实录。
  // 跨机联邦：说话人 fp 随 sfp 必入 p；听者 fp 由其所在节点记的那份 rooms 扫描带入，两台收敛后双方在哪台都能恢复。
  const ps = new Set(); const peers = rooms.get(room);
  if (peers) for (const mm of peers.values()) if (isReal(mm) && mm.fp) ps.add(mm.fp);
  if (m.sfp) ps.add(m.sfp);
  arr.push({ n: m.name || '', fp: m.sfp || '', p: [...ps], t: m.text, o: m.orig || '', ts: Date.now(), mid: m.mid });
  if (arr.length > 200) arr.splice(0, arr.length - 200);
  histSaveSoon();
}
// 只回放"该设备当时在场"的条目；无 fp（旧客户端）拿不到任何历史；无 p 的存量旧条目一律不再回放（M-A 隐私优先）
function histGet(room, fp) {
  const a = hist.get(room); if (!a || !fp) return [];
  return a.filter((h) => h.p && h.p.includes(fp)).slice(-100).map(({ mid, p, ...h }) => h);
}
function histLoad() {
  try {
    for (const [k, v] of Object.entries(JSON.parse(fs.readFileSync(HIST_FILE, 'utf8')))) if (Array.isArray(v) && v.length) hist.set(k, v);
    // M-A 迁移（12-10 业主：更新不得清聊天记录缓存）：存量无 p 条目回填 p=该房间全部发言设备指纹集
    // → 老对话原参与设备照常云端恢复（浏览器缓存本就未动过）；新设备/新人依旧什么都看不到（隐私目标不变）。
    let mig = false;
    for (const [, arr] of hist) {
      if (arr.some((h) => !h.p)) {
        const ps = [...new Set(arr.map((h) => h.fp).filter(Boolean))];
        for (const h of arr) if (!h.p) { h.p = ps; mig = true; }
      }
    }
    if (mig) { histSaveSoon(); console.log('[hist] M-A 迁移：存量条目已回填参与设备指纹集'); }
    const cut = Date.now() - 30 * 864e5; let ch = false;
    for (const [k, v] of hist) if (v[v.length - 1].ts < cut) { hist.delete(k); ch = true; }
    if (ch) histSaveSoon();
    console.log(`[hist] 已载入 ${hist.size} 个房间的历史`);
  } catch {}
}
histLoad();
// SIGTERM/SIGINT 优雅退出（12-10 修：旧版只刷盘不退出，在线 WS/桥连接把事件循环吊住，
// systemd 等满 90s 才 SIGKILL——每次重启实际不可用约 90 秒）。现在：落盘→掐掉所有连接→0.5s 内退出。
let exiting = false;
function gracefulExit() {
  if (exiting) return; exiting = true;
  if (histTimer) clearTimeout(histTimer);
  histFlush(); // 同步落盘
  try { for (const c of wss.clients) { try { c.terminate(); } catch {} } } catch {}
  try { if (bridge) bridge.terminate(); } catch {}
  try { if (server.closeAllConnections) server.closeAllConnections(); server.close(); } catch {}
  setTimeout(() => process.exit(0), 500).unref();
}
process.on('SIGTERM', gracefulExit);
process.on('SIGINT', gracefulExit);

function onBridgeMsg(raw) {
  let m; try { m = JSON.parse(raw); } catch { return; }
  if (m.t === 'member-join') {
    if (addRemote(m.room, m.member)) {
      console.log(`[bridge+] ${m.room} ${m.member.id} "${m.member.name}" lang=${m.member.lang || '?'}`);
      // 发起方约定：普通加入 → 新来者从自己的 joined 名单里看到代理并主动发起，本地端 init:false 等待；
      // 链路重建的 resync → 双方都是"老成员互相认识"，用 id 字典序定发起方（两侧独立计算结果一致）
      const init = !!m.resync;
      for (const o of rooms.get(m.room).values()) if (isReal(o)) memberSend(o, { type: 'peer-joined', id: m.member.id, name: m.member.name, nuid: m.member.nuid, init: init ? o.id < m.member.id : false });
    }
  } else if (m.t === 'member-lang') { // 通话中改语言跨机同步（12-11）：只更新远端代理的 lang
    const ps = rooms.get(m.room); const mm = ps && ps.get(m.id);
    if (mm && mm.kind === 'remote' && ['id', 'en', 'zh', 'vi'].includes(m.lang)) { mm.lang = m.lang; console.log(`[bridge~] ${m.room} ${m.id} lang→${m.lang}`); }
  } else if (m.t === 'member-leave') {
    dropRemote(m.room, m.id);
  } else if (m.t === 'host-event') { // 房主离开/返回/解散跨机转发：通知对端服务器的本地真实成员（房主在另一台时本机朋友也要收到）
    const ps = rooms.get(m.room);
    if (ps) for (const mm of ps.values()) if (isReal(mm)) memberSend(mm, { type: m.event, ms: m.ms, reason: m.reason });
  } else if (m.t === 'host-claim') { // 对端已选出房主（12-10 修复跨机误选）：本机没记录→照抄（hostId=null 表示房主在对端机）；
    // 本机也已选出本地房主→按 bornAt 先进房者胜，输家让位（此后其 leaveRoom 因 hostId 不匹配不再误发 host-left）
    const meta = roomMeta.get(m.room);
    if (!meta) roomMeta.set(m.room, { hostId: null, hostKey: m.hostKey, goneAt: 0, timer: null, bornAt: m.bornAt || Date.now() });
    else if (meta.hostId && (m.bornAt || 0) < (meta.bornAt || 0)) { console.log(`[host-claim] ${m.room} 让位对端房主（其更早 ${meta.bornAt - m.bornAt}ms）`); if (meta.timer) { clearTimeout(meta.timer); meta.timer = null; } meta.hostId = null; meta.hostKey = m.hostKey; meta.bornAt = m.bornAt; }
  } else if (m.t === 'deliver') {
    const dst = (rooms.get(m.room) || new Map()).get(m.to || (m.msg && m.msg.to));
    if (m.msg && m.msg.type === 'sub' && !m.msg.partial) histAdd(m.room, m.msg); // 云端历史：跨机定句在接收侧也记一条（同 mid 去重）
    if (dst && isReal(dst)) memberSend(dst, m.msg); // 只投递给本地真实成员，绝不回桥（防环）
  }
}
// 僵尸桥防御（踩坑 22）：TCP 半开时 ws 库不会触发 close，拨号器 40 分钟不重拨。
// 双向 20s ping、60s 无任何回包（pong/message）判定假死 → terminate 走 close 重拨流程。
function bridgeKeepalive(ws) {
  let lastSeen = Date.now();
  ws.on('pong', () => { lastSeen = Date.now(); });
  ws.on('message', () => { lastSeen = Date.now(); });
  const iv = setInterval(() => {
    if (bridge !== ws) { clearInterval(iv); return; }
    if (Date.now() - lastSeen > 60000) {
      console.log('[bridge] keepalive 超时 60s，判定假死，断开重拨');
      clearInterval(iv);
      try { ws.terminate(); } catch {}
      return;
    }
    try { ws.ping(); } catch {}
  }, 20000);
  iv.unref();
}
function bridgeDial() { // 拨号侧（新加坡）
  if (!BRIDGE_URL || !BRIDGE_SECRET) return;
  let ws;
  try { ws = new WebSocket(BRIDGE_URL); } catch { setTimeout(bridgeDial, 5000); return; }
  ws.on('open', () => {
    ws.send(JSON.stringify({ t: 'hello', secret: BRIDGE_SECRET, server: SERVER_ID }));
    bridge = ws;
    console.log('[bridge] dialed to', BRIDGE_URL);
    ws.on('message', onBridgeMsg);
    bridgeKeepalive(ws);
    bridgeResync();
  });
  ws.on('error', () => {});
  ws.on('close', () => { if (bridge === ws) bridgeDown(); if (!exiting) setTimeout(bridgeDial, 5000); });
}
bridgeDial();

// ---------- 长轮询信令（WebSocket 被代理/中继破坏时的兜底） ----------
function readBody(req) {
  return new Promise((resolve) => {
    let b = '';
    req.on('data', (c) => { b += c; if (b.length > 1e5) { resolve(null); req.destroy(); } }); // R2/M-C：超限先 resolve 再掐（旧版悬挂到 socket 关闭，且调用方收 502 而非 400）
    req.on('end', () => { try { resolve(JSON.parse(b || '{}')); } catch { resolve(null); } });
  });
}

// ---------- 安全限流（2026-12-07 渗透测试 H3/M1/M4）：按 IP 滑窗计数 ----------
function clientIp(req) {
  // R2/C1 修复（12-10 源码审计）：旧版取 XFF 第一段——两台 nginx 均为追加式（$proxy_add_x_forwarded_for），
  // 第一段是客户端自带值 → 每请求伪造即可绕过全部 IP 限流（join 爆破冷却/invite/volc/ntk/log 全架空）。
  // 两台均已配 X-Real-IP=$remote_addr（proxy_set_header 覆盖式，客户端注入值被替换掉）→ 优先信它；
  // 退回 XFF 最后一段（nginx 追加的真实对端 IP）；最后 socket。
  const xri = String(req.headers['x-real-ip'] || '').trim();
  if (xri) return xri;
  const xf = String(req.headers['x-forwarded-for'] || '').split(',').pop().trim();
  return xf || req.socket.remoteAddress || '?';
}
const rl = new Map(); // key -> {n, t}
function rlHit(key, max, winMs) {
  const now = Date.now();
  let a = rl.get(key);
  if (!a || now - a.t > winMs) { a = { n: 0, t: now }; rl.set(key, a); }
  a.n++;
  return a.n > max;
}
setInterval(() => { const now = Date.now(); for (const [k, a] of rl) if (now - a.t > 300000) rl.delete(k); }, 120000).unref();

// ---------- 错口令拉黑 + 滑块验证码（12-10 业主定案：1 分钟错 6 次 → 拉黑 1 小时；滑块通过立即解封） ----------
// 拉黑期内该 IP 一切进房尝试（含正确密码、邀请令牌）返回 error:'captcha' → 前端弹自研滑块；
// 过码拿令牌（HMAC 绑 IP、30 分钟）随 join 重发 → 解封放行。内存表，重启清零（误伤解锁=重启）。
const BAN_WINDOW_MS = 60000, BAN_THRESHOLD = 6, BAN_MS = 3600000;
const badpassCnt = new Map(); // ip -> {n, t}（1 分钟滑窗）
const ipBan = new Map(); // ip -> 解封时间戳
function banCheck(ip) { const u = ipBan.get(ip); return !!u && u > Date.now(); }
function banNote(ip) {
  const now = Date.now();
  let e = badpassCnt.get(ip);
  if (!e || now - e.t > BAN_WINDOW_MS) { e = { n: 0, t: now }; badpassCnt.set(ip, e); }
  e.n++;
  if (e.n >= BAN_THRESHOLD && !banCheck(ip)) {
    ipBan.set(ip, now + BAN_MS);
    console.log(`[ban] ${ip} 1 分钟内错口令 ${e.n} 次 → 拉黑 1 小时（滑块可提前解锁）`);
  }
}
setInterval(() => { const now = Date.now(); for (const [k, v] of ipBan) if (v <= now) ipBan.delete(k); for (const [k, e] of badpassCnt) if (now - e.t > 300000) badpassCnt.delete(k); for (const [k, e] of capPassCnt) if (now - e.t > CAP_PASS_WIN + 600000) capPassCnt.delete(k); }, 300000).unref();

// 滑块验证码（自研零依赖）：服务端出随机缺口 SVG 题（缺口 x 为答案，不下发），客户端拖拼图对位提交 x+轨迹统计；
// 校验=位置容差 ±8px + 答题耗时 ≥600ms + 轨迹采样 ≥6 点 + 题目一次性消费（失败也要重新出题，防重放/暴搜）。
// 密钥：优先 BRIDGE_SECRET；未配则每次启动随机（令牌随重启失效，绝不用源码公开兜底值——同 C2 原则）。
const CAP_SECRET = process.env.BRIDGE_SECRET || crypto.randomBytes(16).toString('hex');
const capChallenges = new Map(); // id -> {x, y, t0, ip}
// 防"错6次→秒过码→再错6次"无限循环（脚本可自动过码，拉黑本应封顶尝试量）：
// 每 IP 每小时最多过码 3 次 → 每小时口令尝试硬上限 = 4 轮 × 6 = 24 次/IP。真人 1 小时输错 24 次不存在。
const CAP_PASS_MAX = 3, CAP_PASS_WIN = 3600000;
const capPassCnt = new Map(); // ip -> {n, t}
function capPassGet(ip) {
  const now = Date.now();
  let e = capPassCnt.get(ip);
  if (!e || now - e.t > CAP_PASS_WIN) { e = { n: 0, t: now }; capPassCnt.set(ip, e); }
  return e;
}
function capIssue(req, res) {
  const ip = clientIp(req);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  if (rlHit('capissue:' + ip, 10, 60000)) { res.writeHead(429); return res.end('{"error":"wait"}'); }
  const id = crypto.randomBytes(8).toString('hex');
  const x = 90 + Math.floor(Math.random() * 181); // 缺口中心 x ∈ [90,270]（画布宽 320、拼图 40）
  const y = 30 + Math.floor(Math.random() * 81);  // 缺口中心 y ∈ [30,110]（画布高 140）
  capChallenges.set(id, { x, y, t0: Date.now(), ip });
  const hue = Math.floor(Math.random() * 360);
  let deco = '';
  for (let i = 0; i < 7; i++) deco += `<circle cx="${(Math.random() * 320) | 0}" cy="${(Math.random() * 140) | 0}" r="${6 + ((Math.random() * 16) | 0)}" fill="hsl(${(Math.random() * 360) | 0},65%,60%,.35)"/>`;
  const grad = `<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="hsl(${hue},70%,66%)"/><stop offset="1" stop-color="hsl(${(hue + 90) % 360},70%,44%)"/></linearGradient></defs>`;
  const bg = `<svg xmlns="http://www.w3.org/2000/svg" width="320" height="140">${grad}<rect width="320" height="140" fill="url(#g)"/>${deco}<rect x="${x - 20}" y="${y - 20}" width="40" height="40" rx="7" fill="rgba(0,0,0,.6)"/></svg>`;
  const piece = `<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40">${grad}<rect x="1" y="1" width="38" height="38" rx="7" fill="url(#g)" stroke="#fff" stroke-opacity=".9" stroke-width="1.5"/></svg>`;
  res.end(JSON.stringify({ id, bg, piece, y, debug: process.env.CAPTCHA_DEBUG ? x : undefined }));
}
async function capSolve(req, res) {
  const ip = clientIp(req);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  if (rlHit('capsolve:' + ip, 10, 60000)) { res.writeHead(429); return res.end('{"ok":false,"error":"wait"}'); }
  const body = await readBody(req);
  const c = body && capChallenges.get(String(body.id));
  if (!c || c.ip !== ip) return res.end('{"ok":false,"error":"again"}');
  const dur = Date.now() - c.t0;
  const tr = body.track || {};
  // 新式（滑到底）：p≥0.95 即到位；旧式（拼图对位，兼容未刷新页面）：x 对缺口 ±8px。
  // 仅成功才消费题目——失败可同题重试，杜绝旧版"失败→重新出题→429 限流"死循环。
  const okPos = (body.p !== undefined) ? Number(body.p) >= 0.95 : Math.abs(Number(body.x) - (c.x - 20)) <= 8;
  if (!okPos || dur < 300 || (tr.pts | 0) < 6) return res.end('{"ok":false,"error":"bad"}');
  const pc = capPassGet(ip);
  if (pc.n >= CAP_PASS_MAX) return res.end('{"ok":false,"error":"wait"}'); // 本小时过码额度用完：题目不消费也没用，硬等
  pc.n++;
  capChallenges.delete(String(body.id)); // 一次性消费（成功才删）
  const exp = Date.now() + 1800000;
  const sig = crypto.createHmac('sha256', CAP_SECRET).update(ip + '.' + exp).digest('hex').slice(0, 16);
  ipBan.delete(ip); badpassCnt.delete(ip); // 过码=立即解封+清计数
  console.log(`[ban] ${ip} 滑块验证通过，解封`);
  res.end(JSON.stringify({ ok: true, token: Buffer.from(ip + '.' + exp + '.' + sig).toString('base64url') }));
}
function capOk(ip, token) {
  if (!token) return false;
  try {
    const parts = Buffer.from(String(token), 'base64url').toString('utf8').split('.');
    if (parts.length !== 3) return false;
    const [tip, texp, tsig] = parts;
    const exp = parseInt(texp, 10);
    if (!exp || Date.now() > exp || tip !== ip) return false;
    const sig = crypto.createHmac('sha256', CAP_SECRET).update(tip + '.' + texp).digest('hex').slice(0, 16);
    return safeEq(sig, tsig);
  } catch { return false; }
}
// join 前置闸门：没拉黑直接过；拉黑中但持有效过码令牌→放行（解封）；否则回 captcha 让前端弹滑块
function banGate(ip, token) {
  if (!banCheck(ip)) return '';
  if (capOk(ip, token)) { ipBan.delete(ip); badpassCnt.delete(ip); return ''; }
  return 'captcha';
}
setInterval(() => { const now = Date.now(); for (const [k, c] of capChallenges) if (now - c.t0 > 300000) capChallenges.delete(k); }, 120000).unref();

async function handlePoll(req, res) {
  const u = new URL(req.url, 'http://x');
  const action = u.searchParams.get('action');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  const json = (o) => { if (!res.writableEnded) res.end(JSON.stringify(o)); };

  if (action === 'fetch') {
    const room = u.searchParams.get('room');
    const me = u.searchParams.get('me');
    const m = rooms.get(roomKey(u.searchParams.get('site'), room))?.get(me);
    if (!m || m.kind !== 'poll' || u.searchParams.get('stk') !== m.stk) return json({ ok: false }); // 必须是"该成员本人"（持 stk），堵住冒名窥听信令队列
    m.ts = Date.now();
    if (m.queue.length) return json({ ok: true, msgs: m.queue.splice(0) });
    const t0 = Date.now();
    const timer = setInterval(() => {
      if (res.writableEnded) return clearInterval(timer);
      if (m.queue.length) { clearInterval(timer); return json({ ok: true, msgs: m.queue.splice(0) }); }
      if (Date.now() - t0 > 20000) { clearInterval(timer); return json({ ok: true, msgs: [] }); }
    }, 400);
    req.on('close', () => clearInterval(timer));
    return;
  }

  const body = await readBody(req);
  if (!body) return json({ ok: false });

  if (action === 'join') {
    const ip = clientIp(req);
    const berr = banGate(ip, body.ctk); if (berr) return json({ ok: false, error: berr }); // 拉黑中：无有效过码令牌→captcha
    if (rlHit('join:' + ip, 12, 60000)) return json({ ok: false, error: 'wait' }); // 进房尝试限流（含爆破）：12 次/分钟
    let passOk = checkPass(body.room, body.password);
    if (!passOk && body.invite) { if (checkInvite(body.invite, roomKey(body.site, body.room))) passOk = true; } // 邀请令牌免密（无状态，跨机可验）
    if (!passOk) {
      banNote(ip); // 1 分钟滑窗，错 6 次 → 拉黑 1 小时（滑块可提前解锁）
      return json({ ok: false, error: 'badpass' });
    }
    const r = joinRoom('poll', { queue: [] }, body.room, body.name, body.lang, body.dst, body.site, body.fp, body.rtc);
    if (r.error) return json({ ok: false, error: r.error });
    return json({ ok: true, clientId: r.clientId, peers: r.peers, rtc: r.rtc, nuid: r.member.nuid, stk: r.member.stk, ntk: r.member.ntk, hist: histGet(r.room, r.member.fp) });
  }
  if (action === 'send') {
    const rkey = roomKey(body.site, body.room);
    const peers = rooms.get(rkey);
    const src = peers?.get(body.from);
    if (src && body.stk !== src.stk) return json({ ok: false }); // 必须是成员本人：堵住"知道 clientId 就冒名注入 SDP/搅乱通话"
    const d = body.data || {};
    if (src && d.type === 'asr') { src.ts = Date.now(); handleAsr(rkey, src, d); return json({ ok: true }); }
    if (src && d.type === 'lang') { // 12-11 通话中改语言（轮询通道，同 ws 侧逻辑）
      const ml2 = ['id', 'en', 'vi'].includes(d.lang) ? d.lang : 'zh';
      src.lang = ml2;
      src.dst = ['id', 'en', 'zh'].includes(d.dst) ? d.dst : (ml2 === 'id' || ml2 === 'en' ? 'zh' : 'id');
      bridgeSend({ t: 'member-lang', room: rkey, id: src.id, lang: ml2 }); // 跨机同步（同 ws 侧）
      console.log(`[lang] ${rkey} ${src.id} → ${ml2} (poll)`);
      return json({ ok: true });
    }
    if (src && ['offer', 'answer'].includes(d.type)) console.log(`[relay:poll] ${rkey} ${d.type} ${body.from}→${body.to}`);
    if (src) { src.ts = Date.now(); relay(rkey, body.from, body.to, d); }
    else return json({ ok: false }); // N1（复测 2026-12-07）：成员不存在/已离场时不再假报受理，与 fetch/leave 生命周期一致
    return json({ ok: true });
  }
  if (action === 'leave') {
    const rkey = roomKey(body.site, body.room);
    const mm = rooms.get(rkey)?.get(body.from);
    if (mm && body.stk !== mm.stk) return json({ ok: false }); // 此前任何人拿 clientId 即可把别人踢出房间（DoS）
    leaveRoom(rkey, body.from);
    return json({ ok: true });
  }
  json({ ok: false });
}

// ---------- 实时翻译字幕（讯飞 IAT 识别 + Spark Lite 翻译；未配置密钥自动关闭） ----------
const XF = {
  appId: process.env.XF_APPID || '',
  apiKey: process.env.XF_APIKEY || '',
  apiSecret: process.env.XF_APISECRET || '',
  sparkDomain: process.env.XF_SPARK_DOMAIN || 'general',
  sparkPath: process.env.XF_SPARK_PATH || '/v1.1/chat',
  dailyLimit: parseInt(process.env.XF_DAILY_LIMIT || '800', 10) // 每日识别会话上限，防刷
};
// 讯飞国际站 IST（2026-12-07 开通：印尼语/英语/越南语，新加坡区 ist-api-sg——SG 机的印尼语音频不再跨境回国内集群，
// 根治晚间国内引擎 10008/定句拖沓问题；额度 5 小时/2027-03-07 前，用完自动回退国内 niche）
const XF_INTL = {
  appId: process.env.XF_INTL_APPID || '',
  apiKey: process.env.XF_INTL_APIKEY || '',
  apiSecret: process.env.XF_INTL_SECRET || ''
};
let intlDead = false; // 额度耗尽(11201)/鉴权异常时置位，本进程内 id 会话回退国内 niche
// 火山引擎 RTC（唯一媒体引擎）
// token 算法从官方临时Token逆向并逐字节 HMAC 验证通过：int16LE(len)+msg+int16LE(32)+HmacSHA256(appKey,msg)，msg 小端
const VOLC = { appId: process.env.VOLC_APPID || '', appKey: process.env.VOLC_APPKEY || '', ak: process.env.VOLC_AK || '', sk: process.env.VOLC_SK || '', region: process.env.VOLC_REGION || 'cn-beijing' };
const RTC_ENGINE = process.env.RTC_ENGINE || 'volc'; // 默认火山
// ③ 冻结僵尸服务端踢除（2026-12-08 业主）：app 级心跳 act 超过此毫秒无更新=页面被系统冻结（JS 停但 WS 仍自动 pong），
// 调火山 OpenAPI 强制移出房间停止在房计费。需 VOLC_AK/VOLC_SK 才启用（未配则整个机制跳过，零影响）。
const VOLC_KICK_MS = parseInt(process.env.VOLC_KICK_MS || '150000', 10);
// 用 BanRoomUser（火山推荐，替代已废弃的 KickUser）。关键：全球 scope 应用必须走【无区域全局端点 rtc.volcengineapi.com】
// + Version 2023-11-01 + 参数 RoomId/UserId（不是区域端点/RoomName，那是 KickUser 的老写法，全球应用找不到房间）。
// ForbiddenInterval=0 = 踢出但允许立即重进（冻结僵尸解冻后能重连，不会误禁）。签名 scope 区域仍用 VOLC.region。
function volcKickUser(roomName, userName) {
  return new Promise((resolve) => {
    if (!VOLC.ak || !VOLC.sk) return resolve({ skipped: 'no-ak-sk' });
    const region = VOLC.region, service = 'rtc', host = 'rtc.volcengineapi.com', action = 'BanRoomUser', version = '2023-11-01';
    const sha = (d) => crypto.createHash('sha256').update(d).digest('hex');
    const hmac = (k, d) => crypto.createHmac('sha256', k).update(d, 'utf8').digest();
    const xDate = new Date().toISOString().replace(/[-:]|\.\d{3}/g, ''), sd = xDate.slice(0, 8);
    const body = JSON.stringify({ AppId: VOLC.appId, RoomId: roomName, UserId: userName, ForbiddenInterval: 0 });
    const qs = `Action=${action}&Version=${version}`;
    const ch = `content-type:application/json\nhost:${host}\nx-date:${xDate}\n`, sh = 'content-type;host;x-date';
    const cr = ['POST', '/', qs, ch, sh, sha(body)].join('\n');
    const scope = `${sd}/${region}/${service}/request`;
    const sts = ['HMAC-SHA256', xDate, scope, sha(cr)].join('\n');
    let k = hmac(VOLC.sk, sd); k = hmac(k, region); k = hmac(k, service); k = hmac(k, 'request');
    const sig = crypto.createHmac('sha256', k).update(sts).digest('hex');
    const auth = `HMAC-SHA256 Credential=${VOLC.ak}/${scope}, SignedHeaders=${sh}, Signature=${sig}`;
    const req = https.request({ host, method: 'POST', path: `/?${qs}`, headers: { 'Content-Type': 'application/json', 'X-Date': xDate, 'Host': host, 'Authorization': auth, 'Content-Length': Buffer.byteLength(body) }, timeout: 8000 }, (res) => {
      let d = ''; res.on('data', (c) => d += c); res.on('end', () => resolve({ status: res.statusCode, body: d.slice(0, 200) }));
    });
    req.on('error', (e) => resolve({ err: e.message }));
    req.on('timeout', () => { req.destroy(); resolve({ err: 'timeout' }); });
    req.write(body); req.end();
  });
}
function volcToken(roomId, userId, ttlSec = 86400) {
  const now = Math.floor(Date.now() / 1000);
  const expireAt = now + ttlSec;
  const i16 = (v) => Buffer.from(Int16Array.of(v).buffer);
  const i32 = (v) => Buffer.from(Int32Array.of(v).buffer);
  const str = (s) => { const b = Buffer.from(String(s), 'utf8'); return Buffer.concat([i16(b.length), b]); };
  const privs = Buffer.concat([i16(6)].concat([0, 1, 2, 3, 4, 5].map((k) => Buffer.concat([i16(k), i32(expireAt)]))));
  const msg = Buffer.concat([i32(crypto.randomInt(0, 2147483647)), i32(now), i32(expireAt), str(roomId), str(userId), privs]);
  const sig = crypto.createHmac('sha256', VOLC.appKey).update(msg).digest();
  return '001' + VOLC.appId + Buffer.concat([i16(msg.length), msg, i16(sig.length), sig]).toString('base64');
}
const DS = {
  // DeepSeek 官方 API（2026-12-04 从 a6api 中转切换，延迟减半）；模型 deepseek-flash 是推理模型，
  // 必须带 thinking:{type:'disabled'}（实测 505ms vs 1130ms+，且不烧 reasoning token）
  base: process.env.DS_BASE || 'https://api.deepseek.com/v1',
  key: process.env.DS_API_KEY || '',
  model: process.env.DS_MODEL || 'deepseek-flash'
};
let xfUsed = { day: '', n: 0 };
function xfQuotaOk() {
  const today = new Date().toISOString().slice(0, 10);
  if (xfUsed.day !== today) xfUsed = { day: today, n: 0 };
  if (xfUsed.n >= XF.dailyLimit) {
    if (xfUsed.n === XF.dailyLimit) { console.log(`[sub] 今日识别额度已用完（${XF.dailyLimit} 次），明天自动恢复`); xfUsed.n++; }
    return false;
  }
  xfUsed.n++;
  if (xfUsed.n % 50 === 0) console.log(`[sub] 今日已用识别次数: ${xfUsed.n}`);
  return true;
}
const LANGS = {
  zh: { language: 'zh_cn', domain: 'iat', accent: 'mandarin', target: '印尼语（Bahasa Indonesia）' },
  id: { language: 'ga', domain: 'iat', accent: 'indonesian', target: '中文' }
};

function xfSign(host, path, cred) {
  const c = cred || XF; // 国际站账号（IST）传 XF_INTL，默认国内
  const date = new Date().toUTCString();
  const authOrigin = `host: ${host}\ndate: ${date}\nGET ${path} HTTP/1.1`;
  const signature = crypto.createHmac('sha256', c.apiSecret).update(authOrigin).digest('base64');
  const authorization = Buffer.from(`api_key="${c.apiKey}", algorithm="hmac-sha256", headers="host date request-line", signature="${signature}"`).toString('base64');
  return `wss://${host}${path}?authorization=${encodeURIComponent(authorization)}&host=${encodeURIComponent(host)}&date=${encodeURIComponent(date)}`;
}

// IAT 引擎参数表（鉴权同款 hmac-sha256，host/path/payload 字段名按产品区分）
// zh = 语音听写大模型（中英）V2.0（huabei-1，payload.audio 带 seq）：eos 可到 600ms，dwa=wpgs 动态修正，opt=2 带标点
// id = 印尼语听写·流式版（老 iat-api.xfyun.cn/v2/iat，payload.data 无 seq）：language=ga+accent=indonesian，账号里剩万余次额度
// id_slm = 多语种免切大模型（ln=zh|id），env ASR_ID_ENGINE=slm 时启用（回退用）
const IAT_ENGINES = {
  zh: { host: 'iat.cn-huabei-1.xf-yun.com', path: '/v1', payloadKey: 'audio', iat: { domain: 'spark_asr_v2', language: 'zh_cn', accent: 'mandarin', eos: 600, dwa: 'wpgs', opt: 2 } },
  id: { host: 'iat-niche-api.xfyun.cn', path: '/v2/iat', payloadKey: 'data', iat: { domain: 'iat', language: 'id_ID', accent: 'mandarin', eos: 2000, ptt: 1 } }, // 小语种专用 host；参数值以控制台为准（id_ID+mandarin 实测正确，ga/indonesia 会静默回退中文模型）。eos=2000：老引擎无逐词草稿，切太快句子碎、上下文少识别差（eos=800 实测丢词），准确率优先
  id_slm: { host: 'iat.cn-huabei-1.xf-yun.com', path: '/v1', payloadKey: 'audio', iat: { domain: 'slm', language: 'mul_cn', accent: 'mandarin', ln: 'zh|id', eos: 2000 } },
  // 讯飞国际站 IST（新加坡区，扁平老协议+dwa=Wpgs 逐词修正；无 eos 参数，靠客户端主动定句）。文档 global.xfyun.cn/doc/rtasr/rtasr/API.html
  id_intl: { host: 'ist-api-sg.xf-yun.com', path: '/v2/ist', payloadKey: 'data', intl: true, iat: { language: 'id_id', accent: 'mandarin', domain: 'ist_hy', dwa: 'Wpgs', punc: 1, nunum: 1 } },
  en_intl: { host: 'ist-api-sg.xf-yun.com', path: '/v2/ist', payloadKey: 'data', intl: true, iat: { language: 'en_us', accent: 'mandarin', domain: 'ist_open', dwa: 'Wpgs', punc: 1, nunum: 1 } }, // 探针/备用：英文（越南语=vi_vn+ist_open）
  vi_intl: { host: 'ist-api-sg.xf-yun.com', path: '/v2/ist', payloadKey: 'data', intl: true, iat: { language: 'vi_vn', accent: 'mandarin', domain: 'ist_open', dwa: 'Wpgs', punc: 1, nunum: 1 } }, // 越南语（2026-12-07 /vn/en 站加越南语，走国际站新加坡区）
  // 国际站短语音识别（2026-12-07 试接印尼语：新加坡区 iat-api-sg，扁平老协议，参数用 vad_eos）
  // 国际站短语音识别（2026-12-07 印尼语启用：新加坡区 iat-api-sg，扁平老协议，vad_eos 端点检测；
  // 实测 id_id+mandarin+domain:iat 识别质量优于国内 niche——"Aku sayang kamu" 一字不差，握手 47~53ms 不跨境）
  id_intl2: { host: 'iat-api-sg.xf-yun.com', path: '/v2/iat', payloadKey: 'data', intl: true, iat: { language: 'id_id', accent: 'mandarin', domain: 'iat', vad_eos: 2000, ptt: 1 } },
  // 越南语短语音（2026-12-10 切换：与印尼语同产品同按次包，探针实测 vi_VN+mandarin+iat 已授权出带声调越南文；
  // 原 vi_intl(IST) 的 5 小时包只作回退。LLM 引擎 vi_cbm 不认 language_name(10163)，未采用）
  vi_intl2: { host: 'iat-api-sg.xf-yun.com', path: '/v2/iat', payloadKey: 'data', intl: true, iat: { language: 'vi_VN', accent: 'mandarin', domain: 'iat', vad_eos: 2000, ptt: 1 } },
  // 英语短语音（2026-12-10 切换：探针实测 en_us+mandarin+iat 已授权，test-en.wav 整句全对、握手 53ms；
  // 与 id/vi 共用按次包。回退=国内 V2.0（中英混说模型，英语本就认得），不是报错——与 vi 不同）
  en_intl2: { host: 'iat-api-sg.xf-yun.com', path: '/v2/iat', payloadKey: 'data', intl: true, iat: { language: 'en_us', accent: 'mandarin', domain: 'iat', vad_eos: 2000, ptt: 1 } }
};
function iatSession(engine, onSentence, onErr, onPartial, onDone) {
  let cfg = IAT_ENGINES[engine] || IAT_ENGINES.id_slm;
  // 印尼语引擎选择（2026-12-07）：默认 国际站 IST(新加坡，需 XF_INTL_* env)→ 额度死/未配置回退国内 niche；env ASR_ID_ENGINE=niche|slm 强制
  // 印尼语引擎选择（2026-12-07 定稿）：国际站短语音识别(新加坡 iat-api-sg，已实测通) → 异常自动回退国内 niche；
  // env ASR_ID_ENGINE=niche|slm|ist 可强制（ist=已弃用的国际站 IST 走 ist-api-sg/v2/ist，保留仅备查）
  if (engine === 'id') {
    const force = process.env.ASR_ID_ENGINE;
    cfg = force === 'slm' ? IAT_ENGINES.id_slm
      : force === 'niche' ? IAT_ENGINES.id
      : force === 'ist' ? IAT_ENGINES.id_intl
      : (XF_INTL.appId && !intlDead) ? IAT_ENGINES.id_intl2 : IAT_ENGINES.id;
  }
  // 越南语只有国际站有模型：未配 XF_INTL（如上海机）直接报错，字幕自动失效而非乱识别
  // 默认短语音 vi_intl2（12-10 切换，与印尼语共用按次包）；异常回退 IST vi_intl；env ASR_VI_ENGINE=ist 强制回 IST
  if (engine === 'vi') {
    if (!XF_INTL.appId) { const e = { push() {}, finish() {}, close() {} }; queueMicrotask(() => { onErr('IST 未配置（vi 需国际站，走新加坡机）'); if (onDone) onDone(); }); return e; }
    const fv = process.env.ASR_VI_ENGINE;
    cfg = fv === 'ist' ? IAT_ENGINES.vi_intl : (!intlDead ? IAT_ENGINES.vi_intl2 : IAT_ENGINES.vi_intl);
  }
  // 英语（2026-12-10 切换）：默认国际站短语音 en_intl2（SG 不跨境，共用按次包）；
  // 未配 XF_INTL（上海机）或 intlDead → 回退国内 V2.0（中英混说，英语照旧识别，不断字幕）；env ASR_EN_ENGINE=zh 强制回退
  if (engine === 'en') {
    const fe = process.env.ASR_EN_ENGINE;
    cfg = fe === 'zh' ? IAT_ENGINES.zh : (!XF_INTL.appId || intlDead ? IAT_ENGINES.zh : IAT_ENGINES.en_intl2);
  }
  const host = cfg.host, path = cfg.path;
  const appId = cfg.intl ? XF_INTL.appId : XF.appId;
  const ws = new WebSocket(xfSign(host, path, cfg.intl ? XF_INTL : null));
  let opened = false, pending = [], sent = 0, dead = false, seqNo = 0, finishing = false, lastPartial = 0;
  const segs = new Map(); let segLs = false; let detected = '';
  const fullText = () => [...segs.keys()].sort((a, b) => a - b).map((k) => segs.get(k)).join('').trim();
  const legacy = cfg.payloadKey === 'data'; // 老 iat-api v2/iat：扁平 {common,business,data} 协议
  const frame = (status, b64) => {
    seqNo++;
    if (legacy) {
      return JSON.stringify({
        common: { app_id: appId },
        business: (status === 0 ? { ...cfg.iat } : undefined), // 老协议 business 无 result 子对象（返回恒为 JSON）
        data: { status, format: 'audio/L16;rate=16000', encoding: 'raw', audio: b64 }
      });
    }
    const f = { header: { app_id: appId, status } };
    if (status === 0) f.parameter = { iat: { ...cfg.iat, result: { encoding: 'utf8', compress: 'raw', format: 'json' } } };
    const a = { encoding: 'raw', sample_rate: 16000, channels: 1, bit_depth: 16, status, audio: b64 };
    if (cfg.payloadKey === 'audio') a.seq = seqNo;
    f.payload = { audio: a };
    return JSON.stringify(f);
  };
  const rawSend = (status, b64) => { try { ws.send(frame(status, b64)); sent++; } catch {} };
  ws.on('open', () => {
    opened = true;
    pending.forEach((b, i) => rawSend(i === 0 ? 0 : 1, b));
    pending = [];
    if (finishing) rawSend(2, '');
  });
  const handleRes = (r) => {
    const txt = (r.ws || []).map((w) => (w.cw || []).map((c) => { if (c.lg) detected = c.lg; return c.w; }).join('')).join('');
    // wpgs 动态修正（V2.0）：pgs=rpl 表示本帧替换 rg=[起sn,止sn] 区间的旧结果；apd/无 则追加
    if (r.pgs === 'rpl' && Array.isArray(r.rg)) { for (let i = r.rg[0]; i <= r.rg[1]; i++) segs.delete(i); }
    if (r.sn != null) segs.set(r.sn, txt);
    if (r.ls) segLs = true;
  };
  const flushSentence = () => {
    if (!segLs) return;
    const full = fullText();
    segs.clear(); segLs = false;
      if (full) onSentence(full, detected); // 语种未检出时由上层按 member.lang 兜底
  };
  // 强制出句（2026-12-06）：会话终结（宽限超时/引擎报错/对端关闭）但没等到 ls 最终帧时，
  // 把已积累的中间识别结果直接当定句发出——"说了一整句屏幕毫无反应"的丢句主因就是这个
  const flushForce = () => {
    if (dead) return;
    const full = fullText();
    segs.clear(); segLs = false;
    if (full) onSentence(full, detected);
  };
  ws.on('message', (d) => {
    let j; try { j = JSON.parse(d); } catch { return; }
    if (process.env.XF_DEBUG) console.log('[iat-dbg]', String(d).slice(0, 200));
    let got = false;
    if (legacy) {
      // 老 v2/iat：错误在顶层 code，结果在 data.result（已是对象），结束在 data.status===2
      if (j.code !== 0) { if (cfg.intl && [11201, 10313, 10105, 10223, 11200].includes(j.code)) { intlDead = true; console.log('[ist] 国际站异常 ' + j.code + '（10223=后端未开通/11200=语言未授权），后续 id 回退 niche、vi 回退 IST'); } flushForce(); onErr('IAT ' + j.code + ': ' + (j.message || '')); close(); return; }
      if (j.data && j.data.result) { handleRes(j.data.result); got = true; }
      if (j.data && j.data.status === 2) { flushSentence(); close(); if (onDone) onDone(); return; }
    } else {
      if (j.header && j.header.code !== 0) { if (cfg.intl && [11201, 10313, 10105, 10223, 11200].includes(j.header.code)) { intlDead = true; console.log('[ist] 国际站异常 ' + j.header.code + '（10223=后端未开通/11200=语言未授权），后续 id 回退 niche、vi 回退 IST'); } flushForce(); onErr('IAT ' + j.header.code + ': ' + (j.header.message || '')); close(); return; }
      const t = j.payload && j.payload.result && j.payload.result.text;
      if (t) { try { handleRes(JSON.parse(Buffer.from(t, 'base64').toString('utf8'))); got = true; } catch {} }
      // 服务端已出最终帧（status=2）：会话即终结，讯飞随后会关连接。主动关闭并通知重建
      if (j.header && j.header.status === 2) { flushSentence(); close(); if (onDone) onDone(); return; }
    }
    if (!got) return;
    // 中间识别结果限流广播（400ms）：对方先看到原文草稿，感知延迟从 3s 级降到 0.5s 级
    if (!segLs && onPartial) {
      const now = Date.now();
      if (now - lastPartial > 400) { const cur = fullText(); if (cur) { lastPartial = now; onPartial(cur, detected); } }
    }
    if (segLs) flushSentence();
  });
  ws.on('error', (e) => { onErr('IAT ws: ' + e.message); close(); });
  ws.on('close', (c, r) => {
    if (process.env.XF_DEBUG) console.log('[iat-close]', c, String(r || '').slice(0, 60));
    // 关键修复：对端关闭（句尾端点后讯飞必关）时通知上层清空 member.iat，
    // 否则后续音频推进已死的会话被静默吞掉——第一句之后字幕永久失效的根因
    if (!dead) { dead = false; flushForce(); dead = true; if (onDone) onDone(); }
  });
  function push(b64) {
    if (dead) return;
    if (!opened) { if (pending.length < 300) pending.push(b64); return; }
    rawSend(sent === 0 ? 0 : 1, b64);
  }
  function finish(b64) { // 发尾帧（status=2）触发服务端立即出最终结果；宽限 6 秒（晚间引擎定句要 5~8s，3s 会把结果掐在门外）
    if (dead || finishing) return;
    finishing = true;
    if (!opened) return;
    rawSend(sent === 0 ? 0 : 2, b64 || '');
    setTimeout(() => { flushForce(); close(); }, 6000);
  }
  function close() {
    if (dead) return; dead = true;
    try { ws.close(); } catch {}
  }
  return { push, finish, close };
}

// 实时语音转写大模型 rtasr_llm（中英+202方言免切）：连续会话不断连、原生中间结果+标点、说完~0.6s定句。
// 中文成员走这里；印尼语成员仍走 IAT ln=zh|id（autominor 37语种权限需工单，批下来后整体迁移）。
// 与 iatSession 同接口 {push(b64), finish(), close()}，回调 (text, detected) 同义。
function rtasrSession(lang, onSentence, onErr, onPartial, onDone) {
  const host = 'office-api-ast-dx.iflyaisol.com', path = '/ast/communicate/v1';
  const pad = (n) => String(n).padStart(2, '0');
  const d = new Date();
  const utc = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}+0800`;
  const p = { accessKeyId: XF.apiKey, appId: XF.appId, audio_encode: 'pcm_s16le', lang: 'autodialect', samplerate: '16000', utc, uuid: crypto.randomBytes(16).toString('hex') };
  const base = Object.keys(p).sort().map((k) => encodeURIComponent(k) + '=' + encodeURIComponent(p[k])).join('&');
  const signature = crypto.createHmac('sha1', XF.apiSecret).update(base).digest('base64');
  const ws = new WebSocket(`wss://${host}${path}?${base}&signature=${encodeURIComponent(signature)}`);
  let opened = false, dead = false, finishing = false, sessionId = '', lastPartial = 0;
  const pending = [];
  const raw = (buf) => { try { ws.send(buf); } catch {} };
  ws.on('open', () => { opened = true; pending.forEach(raw); pending.length = 0; });
  ws.on('message', (rawMsg) => {
    let j; try { j = JSON.parse(rawMsg); } catch { return; }
    let dd = j.data; if (typeof dd === 'string') { try { dd = JSON.parse(dd); } catch { dd = {}; } }
    dd = dd || {};
    // 实测信封 {data:{action,sessionId,...},msg_type}，与文档顶层 action 不一致（协议坑，勿改回）
    const act = dd.action || j.action;
    if (act === 'started') {
      sessionId = dd.sessionId || '';
      if (finishing) finish(); // started 前就收到 end
      return;
    }
    if (act === 'error' || (act === 'end' && String(dd.code || '0') !== '0')) { onErr('RTASR ' + (dd.code || '') + ' ' + (dd.message || '')); close(); return; }
    const st = dd.cn && dd.cn.st;
    if (!st) return;
    let txt = (st.rt || []).map((r) => (r.ws || []).map((w) => (w.cw || []).map((c) => c.w).join('')).join('')).join('');
    txt = txt.replace(/^[，。、！？；,.!?\s]+/, '').trim(); // 定句帧常带前导标点
    if (String(st.type) === '0') { if (txt) onSentence(txt, 'zh'); } // 注意：type 实测是字符串 "0"/"1"，勿用 ===0
    else if (txt && Date.now() - lastPartial > 400) { lastPartial = Date.now(); onPartial(txt, 'zh'); }
  });
  ws.on('error', (e) => { onErr('RTASR ws: ' + e.message); close(); });
  ws.on('close', () => { if (!dead) { dead = true; onDone(); } });
  function push(b64) {
    if (dead || finishing) return;
    const buf = Buffer.from(b64, 'base64');
    if (!opened) { if (pending.length < 300) pending.push(buf); return; }
    raw(buf);
  }
  function finish() { // 发结束标识，宽限 3 秒收最终帧
    if (dead || finishing) return;
    finishing = true;
    if (!opened || !sessionId) return;
    raw(Buffer.from(JSON.stringify({ end: true, sessionId })));
    setTimeout(close, 3000);
  }
  function close() { if (dead) return; dead = true; try { ws.close(); } catch {} }
  return { push, finish, close };
}

// NiuTrans 机器翻译 POST https://ntrans.xfyun.cn/v2/ots（HMAC-SHA256 + digest 鉴权）
function mtTranslate(text, from, to) {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify({
      common: { app_id: XF.appId },
      business: { from, to, detect: 0 },
      data: { text: Buffer.from(text, 'utf8').toString('base64') }
    });
    const host = 'ntrans.xfyun.cn', path = '/v2/ots';
    const date = new Date().toUTCString();
    const digest = crypto.createHash('sha256').update(body).digest('base64');
    const sigOrigin = `host: ${host}\ndate: ${date}\nPOST ${path} HTTP/1.1\ndigest: SHA-256=${digest}`;
    const signature = crypto.createHmac('sha256', XF.apiSecret).update(sigOrigin).digest('base64');
    const req = https.request({
      hostname: host, path, method: 'POST', timeout: 10000,
      headers: {
        'Content-Type': 'application/json', 'Accept': 'application/json',
        'Host': host, 'Date': date, 'Digest': `SHA-256=${digest}`,
        'Authorization': `api_key="${XF.apiKey}", algorithm="hmac-sha256", headers="host date request-line digest", signature="${signature}"`
      }
    }, (res) => {
      let buf = '';
      res.on('data', (d) => buf += d);
      res.on('end', () => {
        try {
          const j = JSON.parse(buf);
          if (j.code !== 0) return reject(new Error('MT ' + j.code + ' ' + (j.message || '')));
          const dst = ((j.data || {}).result || {}).trans_result || {};
          resolve(String(dst.dst || '').trim());
        } catch (e) { reject(new Error('MT 响应解析失败')); }
      });
    });
    req.on('error', reject);
    req.on('timeout', () => { req.destroy(new Error('MT 超时')); });
    req.write(body); req.end();
  });
}

// Spark Lite 翻译（备用通道）
function sparkTranslate(text, targetName, hint) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(xfSign('spark-api.xf-yun.com', XF.sparkPath));
    const timer = setTimeout(() => { try { ws.close(); } catch {} reject(new Error('Spark 超时')); }, 15000);
    ws.on('open', () => ws.send(JSON.stringify({
      header: { app_id: XF.appId, status: 2 },
      parameter: { chat: { domain: XF.sparkDomain, max_tokens: 300 } },
      payload: { message: { text: [{ role: 'user', content: `${hint || ''}把这句话翻译成${targetName}（按语义意译成自然表达，严禁音译，只输出译文）：\n${text}` }] } }
    })));
    let out = '';
    ws.on('message', (d) => {
      let j; try { j = JSON.parse(d); } catch { return; }
      if (j.header && j.header.code !== 0) { clearTimeout(timer); try { ws.close(); } catch {} reject(new Error('Spark ' + j.header.code + ' ' + (j.header.message || ''))); return; }
      const c = j.payload && j.payload.choices && j.payload.choices.text && j.payload.choices.text[0];
      if (c && c.content) out += c.content;
      if (j.header && j.header.status === 2) { clearTimeout(timer); try { ws.close(); } catch {} resolve(out.trim()); }
    });
    ws.on('error', (e) => { clearTimeout(timer); reject(e); });
  });
}

// DeepSeek 翻译（OpenAI 兼容）；hint 用于"中文音译还原"等特殊指令
function deepseekTranslate(text, targetName, hint) {
  return new Promise((resolve, reject) => {
    if (!DS.key) return reject(new Error('DS 未配置'));
    const u = new URL(DS.base.replace(/\/$/, '') + '/chat/completions');
    const body = JSON.stringify({
      model: DS.model, max_tokens: 200, temperature: 0.2, thinking: { type: 'disabled' },
      messages: [{ role: 'user', content: `${hint || ''}把这句话翻译成${targetName}（按语义意译成自然表达，严禁音译，只输出译文）：\n${text}` }]
    });
    const req = https.request({
      hostname: u.hostname, path: u.pathname, method: 'POST', timeout: 8000, // 中转抖动时 8s 内切 NiuTrans，避免整句卡死
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + DS.key }
    }, (res) => {
      let buf = '';
      res.on('data', (d) => buf += d);
      res.on('end', () => {
        try {
          const j = JSON.parse(buf);
          const c = j.choices && j.choices[0] && j.choices[0].message && j.choices[0].message.content;
          if (c) resolve(String(c).trim());
          else reject(new Error('DS 响应无内容: ' + buf.slice(0, 80)));
        } catch { reject(new Error('DS 解析失败 ' + res.statusCode)); }
      });
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('DS 超时')));
    req.write(body); req.end();
  });
}

// 翻译总入口：DeepSeek 优先 → NiuTrans → Spark Lite（hint 透传给 LLM 通道；NiuTrans 统计引擎不需要）
function translate(text, fromCode, toCode, targetName, hint) {
  return deepseekTranslate(text, targetName, hint)
    .catch((e0) => mtTranslate(text, fromCode, toCode).catch((e1) => {
      if (!/licc/.test(e1.message)) throw new Error(e0.message + ' | ' + e1.message);
      return sparkTranslate(text, targetName, hint).catch((e2) => { throw new Error(e0.message + ' | ' + e2.message); });
    }));
}

function handleAsr(room, member, msg) {
  if (!XF.appId || !member) return;
  if (msg.end) {
    if (member.iatIdle) { clearInterval(member.iatIdle); member.iatIdle = null; }
    if (member.iat) { member.iat.finish(''); member.iat = null; }
    return;
  }
  // R2/M-D（12-10 业主定 2MB/分钟）：每成员音频块令牌桶——正常语流 VAD 门控下约 0.5~1MB/分钟，2MB 留 2~4 倍余量；
  // 超限只丢块不杀会话（窗口翻过自动恢复字幕），进房者再也无法狂发 chunk 烧光当日讯飞额度（成本 DoS）。
  // 计数用 base64 长度×3/4 估算解码后 PCM 字节，不另开 Buffer 解码（热路径省 CPU）。
  if (msg.chunk) {
    const now = Date.now();
    if (!member.asrWin || now - member.asrWin > 60000) { member.asrWin = now; member.asrBytes = 0; member.asrDropLogged = false; }
    member.asrBytes += Math.floor(msg.chunk.length * 3 / 4);
    if (member.asrBytes > 2000000) {
      if (!member.asrDropLogged) { member.asrDropLogged = true; console.log(`[asr-limit] ${room} ${member.name} 超 2MB/分钟，本窗口剩余音频块丢弃`); }
      return;
    }
  }
  if (!member.iat) {
    if (!xfQuotaOk()) return;
    const MT = { zh: { code: 'cn', name: '中文' }, en: { code: 'en', name: '英文（English）' }, id: { code: 'id', name: '印尼语（Bahasa Indonesia）' }, vi: { code: 'vi', name: '越南语（Tiếng Việt）' } };
    const normMt = (s) => String(s).replace(/[，。、！？；,.!?\s]/g, ''); // 比较草稿与定句时忽略标点
    const hasCJK = (t) => /[一-龥]/.test(t);
    // 英文站：中英 V2.0 两种语言都认，字幕方向按识别结果文字判定（汉字→zh、拉丁→en），与界面语言无关——
    // 页面默认英文说中文照样出英文字幕；越南语成员走 IST（输出恒越南文），信任声明语言不再按文字猜（vi 与 en 同为拉丁字母无法区分）
    const dstOf = (src) => {
      if (member.site === 'en') {
        if (src !== 'zh') return 'zh';
        // 中文说话人 → 翻给对方选的语言（en/vi）；1对1 场景取房间内另一成员——
        // 跨机时对方是桥代理（kind:'remote'，12-11 修：代理 lang 此前硬编码 zh 导致永远回退 en），也要认
        const ps = rooms.get(room);
        if (ps) for (const [, m] of ps) if (m !== member && (isReal(m) || m.kind === 'remote') && (m.lang === 'vi' || m.lang === 'en')) return m.lang;
        return 'en';
      }
      return member.dst || (src === 'zh' ? 'id' : 'zh');
    };
    const srcLangOf = (detected, text) =>
      detected === 'id' ? 'id' : detected === 'en' ? 'en' : detected === 'vi' ? 'vi' : (detected === 'zh' || detected === 'cn') ? 'zh'
      : (member.site === 'en' && text) ? (member.lang === 'vi' ? 'vi' : hasCJK(text) ? 'zh' : /[A-Za-z]/.test(text) ? 'en' : (member.lang || 'zh'))
      : (member.lang || 'zh');
    // 识别结果混入中文音译字（引擎把印尼语读音用汉字记音）→ 指示 LLM 先还原再意译，且锁死输出语言
    const garbleHint = (src, text) => (src === 'id' && hasCJK(text))
      ? '【注意：下面这段"中文"其实是语音识别把印尼语读音错记成的汉字谐音，不是真正的中文！请先按读音还原出印尼语原句，再把它翻译成中文。最终输出必须是中文，严禁出现拉丁字母或印尼语单词。】' : '';
    // ASR 纠错提示（12-15 业主反馈印尼语转写不准，日志实锤=同音错词/吞空格/英语爪哇语借词）：
    // 让 LLM 按口语上下文先还原最可能的原句再意译——讯飞短语音对连读口语的错词在翻译层修复
    const asrFixHint = (src) => (src === 'id' || src === 'vi' || src === 'en')
      ? '【输入是语音识别原始输出，可能有同音错词、吞空格、英语/方言借词误写（如 ngomong 被写成 moncung、besok-besok 被写成 besokbesok）。请先按口语上下文还原成最可能的原句，再意译。确实无法理解的就按字面直译，严禁编造语义。】' : '';
    const buildHint = (src, text) => garbleHint(src, text) || asrFixHint(src);
    const doTranslate = (text, src, dst, hint) => {
      const p = translate(text, MT[src].code, MT[dst].code, MT[dst].name, hint);
      if (!hint || dst !== 'zh') return p;
      return p.then((tr) => (tr && !hasCJK(tr)) // 还原失败、吐回了印尼语 → 更强指令重试一次
        ? translate(text, MT[src].code, MT[dst].code, MT[dst].name, hint + '上一次回答不是中文，是错误的。这次只输出中文。')
        : tr);
    };
    // 分流：zh/en 成员→语音听写大模型（中英）V2.0（中英混说都能识别）；id 成员→印尼语听写流式版
    const zhFactory = process.env.ASR_ZH_ENGINE === 'rtasr' ? rtasrSession : iatSession;
    // id/vi/en → iatSession 内部引擎表分流（id/vi 国际站短语音，en 国际站短语音·回退 V2.0）；zh → 中英 V2.0
    const engine = member.lang === 'id' ? 'id' : member.lang === 'vi' ? 'vi' : member.lang === 'en' ? 'en' : 'zh';
    const factory = engine === 'zh' ? zhFactory : iatSession;
    const sess = factory(engine,
      (text, detected) => {
        const src = srcLangOf(detected, text);
        const dst = dstOf(src);
        const peers = rooms.get(room); if (!peers) return;
        const tSent = Date.now();
        console.log(`[sub-asr] ${room} ${src} "${String(text).slice(0, 60)}"`); // 识别原文审计（排查"识别不准"用）
        // 延迟探针：asrWait=最后一次草稿到定句的间隔（≈尾静音+引擎收尾），mt=翻译耗时（spec=1 表示复用了投机翻译结果）
        const asrWait = member.lastSubP ? tSent - member.lastSubP : -1;
        if (member.specTimer) { clearTimeout(member.specTimer); member.specTimer = null; }
        const spec = member.spec; member.spec = null;
        const usedSpec = !!(spec && normMt(spec.text) === normMt(text));
        // 对话实录：也发给说话人自己（from===自己时前端渲染成"我"的气泡），双方看到同一段对话；sfp/mid 供云端历史归属与去重
        const sendSub = (tr) => {
          const msg = { type: 'sub', from: member.id, name: member.name, lang: src, orig: text, text: tr, sfp: member.fp || '', mid: ++histSeq };
          histAdd(room, msg);
          for (const [id, m] of peers) memberSend(m, msg);
        };
        if (src === dst) return sendSub(text); // 同语言（如英文站中文用户蹦英文词）直接透传原文
        // 防御：若识别结果混入中文音译字（引擎降级产物），指示 LLM 先还原印尼语再意译；拉丁语种走 ASR 纠错提示
        const hint = buildHint(src, text);
        const fresh = () => doTranslate(text, src, dst, hint);
        (usedSpec ? spec.p.then((tr) => tr || fresh()) : fresh()).then((tr) => {
          console.log(`[sub-timing] ${room} asrWait=${asrWait}ms mt=${Date.now() - tSent}ms spec=${usedSpec ? 1 : 0}`);
          sendSub(tr);
        }).catch((e) => console.log(`[sub-error] ${e.message}`));
      },
      (err) => {
        console.log(`[sub-error] ${err}`);
        // 会话被引擎掐死（10008/10019）：把最近一句投机草稿**抢救**成正式字幕（草稿译文多半已在途/已完成），
        // 否则这句话直接消失，对方屏幕"不出字"只能重说——体感比慢更糟
        const sp = member.spec;
        if (sp && sp.text) {
          const salvageText = sp.text;
          const s2 = srcLangOf(null, salvageText); const d2 = dstOf(s2);
          const emit = (tr) => {
            const ps = rooms.get(room); if (!ps) return;
            for (const [, m] of ps) memberSend(m, { type: 'sub', from: member.id, name: member.name, lang: s2, orig: salvageText, text: tr || salvageText });
          };
          if (s2 === d2) emit(salvageText);
          else sp.p.then((tr) => tr || doTranslate(salvageText, s2, d2, garbleHint(s2, salvageText))).then(emit).catch(() => emit(null));
          console.log(`[sub-salvage] ${room} "${String(salvageText).slice(0, 40)}"`);
        }
        cleanup();
      },
      (text, detected) => {
        // 中间结果：原文草稿即时广播（partial 标记，前端灰显，最终译文覆盖）
        member.lastSubP = Date.now();
        const peers = rooms.get(room); if (!peers) return;
        for (const [id, m] of peers) memberSend(m, { type: 'sub', partial: true, from: member.id, name: member.name, lang: srcLangOf(detected, text), orig: text });
        // 投机翻译：草稿 450ms 无变化（说话人停顿）就先翻，定句文本一致时直接复用，省掉定句后的翻译等待
        const src = srcLangOf(detected, text); const dst = dstOf(src);
        if (src === dst) return;
        if (member.specTimer) clearTimeout(member.specTimer);
        member.specTimer = setTimeout(() => {
          member.specTimer = null;
          const hint = buildHint(src, text);
          const specText = text;
          // 译文草稿提前上屏：投机翻译一完成（定句还没到、草稿未变）就先推灰字**译文**，
          // 用户不用等"识别收尾→定句→翻译"整条串行，体感快 ~1s；定句后正式译文覆盖洗白
          const p = doTranslate(specText, src, dst, hint).then((tr) => {
            if (tr && member.spec && member.spec.text === specText) {
              const ps = rooms.get(room);
              if (ps) for (const [, m] of ps) memberSend(m, { type: 'sub', partial: true, trans: tr, from: member.id, name: member.name, lang: src, orig: specText });
            }
            return tr;
          }).catch(() => null);
          member.spec = { text: specText, p };
        }, 450);
      },
      () => cleanup() // 端点到达/连接关闭 → 清空，下一块音频自动新建会话（否则第一句后字幕失效）
    );
    function cleanup() {
      if (member.specTimer) { clearTimeout(member.specTimer); member.specTimer = null; }
      member.spec = null;
      if (member.iat !== sess) return;
      member.iat = null;
      if (member.iatIdle) { clearInterval(member.iatIdle); member.iatIdle = null; }
    }
    member.iat = sess;
    member.iatTs = Date.now();
    member.iatIdle = setInterval(() => {
      if (Date.now() - member.iatTs > 30000) {
        if (member.iat) member.iat.close();
        member.iat = null; clearInterval(member.iatIdle); member.iatIdle = null;
      }
    }, 10000);
  }
  member.iatTs = Date.now();
  if (msg.chunk) member.iat.push(msg.chunk);
}

// 火山引擎 RTC token：绑定 ntk 票据+限流，roomId/userId 与签发严格一致
function handleVolcToken(req, res, u) {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  if (!VOLC.appId || !VOLC.appKey) { res.writeHead(503); return res.end('{"error":"volc 未配置"}'); }
  const ip = clientIp(req);
  if (rlHit('volc:' + ip, 10, 60000)) { res.writeHead(429); return res.end('{"error":"wait"}'); }
  const site = u.searchParams.get('site') === 'en' ? 'en' : 'id';
  const roomRaw = String(u.searchParams.get('room') || '').trim().toUpperCase().slice(0, 12);
  const volcRoom = site + '-' + roomRaw; // 与 joinRoom 下发的 rtc.room 一致
  const tk = String(u.searchParams.get('tk') || '');
  let owner = null;
  if (tk) { const ps = rooms.get(roomKey(site, roomRaw)); if (ps) for (const [, m] of ps) if (m.ntk === tk) { owner = m; break; } }
  if (!owner) { res.writeHead(403); return res.end('{"error":"tk"}'); }
  if (RTC_ENGINE !== 'volc' && owner.rtcPref !== 'volc') { res.writeHead(403); return res.end('{"error":"engine"}'); } // 仅全局切换或本成员以 ?rtc=volc 进房时可签
  res.end(JSON.stringify({ appId: VOLC.appId, room: volcRoom, uid: String(owner.nuid), token: volcToken(volcRoom, String(owner.nuid), 86400) }));
}

// 邀请短时令牌（2026-12-09 业主：分享链接免密进房，1 小时失效）：房主带 room+pass 铸一个随机 token，
// 客人点链接带 token 即可进房（URL 不暴露密码）。1 小时内可重复用（拉多人/重开）。铸令牌需正确密码。
function handleInvite(req, res, u) {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  const ip = clientIp(req);
  const berr = banGate(ip, u.searchParams.get('ctk')); if (berr) { res.writeHead(429); return res.end(`{"error":"${berr}"}`); } // 拉黑中（邀请接口同样入口）
  if (rlHit('invite:' + ip, 20, 60000)) { res.writeHead(429); return res.end('{"error":"wait"}'); }
  const site = u.searchParams.get('site') === 'en' ? 'en' : 'id';
  const roomRaw = String(u.searchParams.get('room') || '').trim().toUpperCase().slice(0, 12);
  const pass = String(u.searchParams.get('pass') || '');
  const rk = roomKey(site, roomRaw);
  if (!rk) { res.writeHead(400); return res.end('{"error":"noroom"}'); }
  if (!checkPass(roomRaw, pass)) { banNote(ip); return res.end('{"error":"badpass"}'); }
  const token = mintInvite(rk);
  if (!token) return res.end('{"error":"invite-disabled"}'); // R2/C2：未配 BRIDGE_SECRET 时明确拒绝（前端自动退回带密码链接）
  res.end(JSON.stringify({ token, expireIn: 86400 }));
}

// ---------- 客户端错误上报（远程排障用） ----------
// ---------- 用户访问时延记录（12-11 业主定：监控每个用户访问时延） ----------
// 双通道：ev=ws 服务端 ping→pong 实测 RTT（纯网络往返，每成员 ~60s 采样一次）；
// ev=http 客户端 api/version 请求耗时（含 TLS/全路径，轮询用户与大厅停留者也覆盖，每 60s 上报）。
// 追加 data/latency.jsonl（>4MB 轮转 .1），汇总看 scripts/lat-report.sh。
const LAT_FILE = path.join(__dirname, 'data', 'latency.jsonl');
function latLog(o) {
  try {
    o.ts = new Date().toISOString().slice(0, 19).replace('T', ' ');
    fs.mkdirSync(path.dirname(LAT_FILE), { recursive: true });
    try { if (fs.statSync(LAT_FILE).size > 4194304) fs.renameSync(LAT_FILE, LAT_FILE + '.1'); } catch {}
    fs.appendFile(LAT_FILE, JSON.stringify(o) + '\n', () => {});
  } catch {}
}
// A4（12-12 审计）：latency.jsonl 含 昵称+房间+IP，按 30 天滚动删除（启动 + 每 24h），不再只靠 4MB 轮转
function latPrune() {
  try {
    const cut = new Date(Date.now() - 30 * 86400000).toISOString().slice(0, 19).replace('T', ' ');
    const keep = fs.readFileSync(LAT_FILE, 'utf8').split('\n').filter((l) => { try { return JSON.parse(l).ts >= cut; } catch { return false; } });
    const now = fs.readFileSync(LAT_FILE, 'utf8').split('\n').filter(Boolean).length;
    if (keep.length !== now) fs.writeFileSync(LAT_FILE, keep.join('\n') + (keep.length ? '\n' : ''));
  } catch {}
}
latPrune(); setInterval(latPrune, 86400000).unref();
// api/log 写入门禁（12-12 审计：此前任意匿名 POST 即可写 journal/污染时延库，仅限流无鉴权）：
// 需要 vclog 凭证 cookie——由 api/version 顺带签发（HMAC 自签 12h，HttpOnly，页面每 60s 轮询自动续）。
// 浏览器 fetch 同源自动携带无感知；curl 脚本不带 cookie → 静默丢弃（回 204 不给探测信号）。
function logToken() {
  const exp = Date.now() + 43200000;
  return exp + '.' + crypto.createHmac('sha256', CAP_SECRET).update('vclog.' + exp).digest('hex').slice(0, 24);
}
function logTokenOk(v) {
  const p = String(v || '').split('.');
  if (p.length !== 2 || !(Date.now() < +p[0])) return false;
  const sig = crypto.createHmac('sha256', CAP_SECRET).update('vclog.' + p[0]).digest('hex').slice(0, 24);
  return safeEq(sig, p[1]);
}
async function handleLog(req, res) {
  if (rlHit('log:' + clientIp(req), 40, 60000)) { res.writeHead(429); return res.end(); } // 12-12 收紧：120→40/分钟/IP（rtt 1/分+错误突发足够）
  const ck = /(?:^|;\s*)vclog=([^;]+)/.exec(req.headers.cookie || '');
  if (!logTokenOk(ck && ck[1])) { res.writeHead(204); return res.end(); } // 无有效凭证：静默丢弃
  const body = await readBody(req);
  // A1 兜底（12-12 审计）：即使旧版前端/新代码漏脱敏，凭据类键值也不许进 journal
  const redact = (s) => String(s).replace(/((?:token|invite|ctk|stk|ntk|vclog|password|passwd|pass)["'\s]*[:=]\s*["']?)[^\s"',}\]]{6,}/gi, '$1***');
  if (body && body.msg) {
    const rm = /^rtt:(\d{1,5})$/.exec(String(body.msg)); // 客户端时延上报：只进结构化文件，不刷 journal
    if (rm) latLog({ ev: 'http', room: String(body.room || '').slice(0, 16), name: String(body.name || '').slice(0, 24), ip: clientIp(req), ms: +rm[1] });
    else console.log(`[client:${body.ua || '?'}] ${redact(body.msg).slice(0, 300)}`);
  }
  res.writeHead(204); res.end();
}

// ---------- 管理监控页（12-12 业主定：日志+监控页面） ----------
// /admin 壳页无需密钥（不含数据）；数据接口 api/admin/* 全部校验 VC_ADMIN_KEY（query key= 或 x-admin-key 头），
// 未配置密钥=全部 404（等同功能关闭）。日志读取走 journalctl（sudo -n 失败退直读），execFile 定参无 shell 注入面。
const ADMIN_KEY = process.env.VC_ADMIN_KEY || '';
const ADMIN_HTML = '<!doctype html><html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>视频通话 · 监控</title><style>' +
'*{box-sizing:border-box;margin:0}body{background:#0d1117;color:#c9d1d9;font:14px/1.6 -apple-system,"Segoe UI",Roboto,"Microsoft YaHei",sans-serif;padding:14px;max-width:1100px;margin:auto}' +
'h1{font-size:17px;color:#e6edf3;display:flex;align-items:center;gap:8px;flex-wrap:wrap}h2{font-size:13px;color:#8b949e;margin:18px 0 8px;text-transform:uppercase;letter-spacing:.5px}' +
'.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:8px;margin-top:12px}.card{background:#161b22;border:1px solid #21262d;border-radius:10px;padding:10px 12px}.card b{display:block;font-size:20px;color:#e6edf3}.card span{font-size:11px;color:#8b949e}' +
'.ok{color:#3fb950}.bad{color:#f85149}.warn{color:#d29922}table{width:100%;border-collapse:collapse;background:#161b22;border:1px solid #21262d;border-radius:10px;overflow:hidden;font-size:13px}th,td{padding:7px 10px;text-align:left;border-bottom:1px solid #21262d}th{color:#8b949e;font-weight:500;font-size:11px}tr:last-child td{border-bottom:0}' +
'input,select,button{background:#0d1117;color:#c9d1d9;border:1px solid #30363d;border-radius:8px;padding:6px 10px;font:inherit}button{cursor:pointer}button:hover{border-color:#8b949e}' +
'.bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:8px 0}pre{background:#161b22;border:1px solid #21262d;border-radius:10px;padding:10px;font:11px/1.5 ui-monospace,Consolas,monospace;white-space:pre-wrap;word-break:break-all;max-height:420px;overflow:auto}' +
'canvas{background:#161b22;border:1px solid #21262d;border-radius:10px;width:100%;height:160px}.lg{font-size:11px;color:#8b949e}.lg i{display:inline-block;width:10px;height:3px;vertical-align:middle;margin:0 4px 0 10px}' +
'a{color:#58a6ff}</style></head><body>' +
'<h1>📡 视频通话监控 <span id="srv" class="lg"></span><span style="flex:1"></span><a id="peer" href="#" target="_blank" class="lg">对端机 ↗</a> <a href="../" target="_blank" class="lg">打开站点 ↗</a></h1>' +
'<div class="bar"><input id="key" type="password" placeholder="管理密钥" style="width:180px" autocomplete="off"><button onclick="saveKey()">连接</button><label class="lg"><input type="checkbox" id="auto" checked> 自动刷新15s</label><span id="st" class="lg"></span></div>' +
'<div class="cards" id="cards"></div>' +
'<h2>访问时延（今日）</h2><div class="bar"><select id="day"></select><button onclick="loadLat()">刷新</button><span class="lg"><i style="background:#3fb950"></i>ws 网络RTT<i style="background:#58a6ff"></i>http 全路径</span></div>' +
'<canvas id="chart" width="1060" height="320"></canvas><div style="overflow-x:auto"><table id="ltab"></table></div>' +
'<h2>服务端日志</h2><div class="bar"><input id="grep" placeholder="过滤关键字…" style="width:220px"><select id="n"><option>100</option><option selected>200</option><option>500</option></select><button onclick="loadLogs()">拉取</button><label class="lg"><input type="checkbox" id="errOnly"> 只看客户端错误</label></div><pre id="logs">—</pre>' +
'<h2>客户端错误上报</h2><button onclick="loadErr()">拉取最近</button> <span id="errn" class="lg"></span><pre id="errs">—</pre>' +
'<script>' +
'var K=sessionStorage.getItem("vc-admin-key")||new URLSearchParams(location.search).get("key")||"";' +
'function saveKey(){K=document.getElementById("key").value.trim();sessionStorage.setItem("vc-admin-key",K);loadAll()}' +
'document.getElementById("key").value=K;' +
'if(K&&location.search)history.replaceState(null,"",location.pathname);' + // A3：密钥用完即从地址栏/浏览器历史抹掉（API 走 x-admin-key 头）
'function g(p){return fetch("api/admin/"+p,{cache:"no-store",headers:{"x-admin-key":K}}).then(function(r){if(r.status===404)throw new Error("密钥错误或功能未开启");if(r.status===429)throw new Error("请求过频");return r.json()})}' +
'function esc(s){var d=document.createElement("div");d.textContent=s;return d.innerHTML}' +
'function fmtU(s){var d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);return (d?d+"天":"")+(h||d?h+"时":"")+m+"分"}' +
'function card(t,v,c){return "<div class=card><b class="+(c||"")+">"+v+"</b><span>"+t+"</span></div>"}' +
'function loadSum(){return g("summary").then(function(j){' +
'document.getElementById("srv").textContent="机="+j.server+" · 内存"+j.mem+"MB · 运行"+fmtU(j.uptime)+" · 前端版本"+new Date(j.idxM).toLocaleString();' +
'document.getElementById("cards").innerHTML=card("在线成员",j.online,"ok")+card("房间数",j.rooms)+card("联邦桥",j.bridgeUp?"在线":"断开",j.bridgeUp?"ok":"bad")+card("拉黑 IP",j.bans,j.bans?"warn":"")+card("错计数 IP",j.badpassIps)+card("过码计数 IP",j.capPassIps)+card("媒体引擎",j.engine)+card("进程内存",j.mem+"MB");' +
'document.getElementById("st").textContent="更新 "+new Date().toLocaleTimeString();' +
'var peer=location.host.indexOf("www.")===0?location.host.slice(4):"www."+location.host;document.getElementById("peer").href="https://"+peer+"/video/admin?key="+encodeURIComponent(K);' +
'}).catch(function(e){err("summary",e)})}' +
'function loadLat(){return g("latency?date="+(document.getElementById("day").value||today())).then(function(j){' +
'var sel=document.getElementById("day");if(!sel.options.length){for(var i=0;i<7;i++){var d=new Date(Date.now()-i*864e5).toISOString().slice(0,10);var o=document.createElement("option");o.value=o.text=d;sel.appendChild(o)}sel.value=j.day}' +
'var t="<tr><th>用户</th><th>房间</th><th>IP</th><th>ws样本</th><th>ws均</th><th>ws最大</th><th>http样本</th><th>http均</th><th>http最大</th><th>最后活动</th></tr>";' +
'j.users.forEach(function(u){t+="<tr><td>"+esc(u.name)+"</td><td>"+esc(u.room)+"</td><td>"+esc(u.ip)+"</td><td>"+u.ws.n+"</td><td>"+(u.ws.n?Math.round(u.ws.sum/u.ws.n)+"ms":"-")+"</td><td>"+(u.ws.max||"-")+"</td><td>"+u.http.n+"</td><td>"+(u.http.n?Math.round(u.http.sum/u.http.n)+"ms":"-")+"</td><td>"+(u.http.max||"-")+"</td><td class=lg>"+esc(u.last.slice(11))+"</td></tr>"});' +
'if(j.users.length<2)t+="<tr><td colspan=10 class=lg>今日暂无记录（有人进房 1 分钟后出现）</td></tr>";' +
'document.getElementById("ltab").innerHTML=t;draw(j.samples)})}' +
'function today(){return new Date().toISOString().slice(0,10)}' +
'function draw(S){var c=document.getElementById("chart"),x=c.getContext("2d");x.clearRect(0,0,c.width,c.height);if(!S.length)return;' +
'var t0=Date.parse(S[0].ts.replace(" ","T")+"Z"),t1=Date.parse(S[S.length-1].ts.replace(" ","T")+"Z"),mx=Math.max(100,...S.map(function(s){return s.ms}));' +
'x.strokeStyle="#30363d";x.lineWidth=1;for(var i=1;i<4;i++){x.beginPath();x.moveTo(0,c.height*i/4);x.lineTo(c.width,c.height*i/4);x.stroke()}' +
'x.font="20px sans-serif";x.fillStyle="#8b949e";x.fillText(mx+"ms",6,24);x.fillText("0",6,c.height-8);' +
'[["ws","#3fb950"],["http","#58a6ff"]].forEach(function(se){x.strokeStyle=se[1];x.lineWidth=2;x.beginPath();var f=0;S.forEach(function(s){if(s.ev!==se[0])return;var px=(Date.parse(s.ts.replace(" ","T")+"Z")-t0)/Math.max(1,t1-t0)*c.width,py=c.height-(s.ms/mx)*(c.height-40)-20;if(!f){x.moveTo(px,py);f=1}else x.lineTo(px,py)});x.stroke()})}' +
'function loadLogs(){var p=document.getElementById("errOnly").checked?"errors":"logs?n="+document.getElementById("n").value+"&grep="+encodeURIComponent(document.getElementById("grep").value);' +
'return g(p).then(function(j){var L=j.lines||[];document.getElementById("logs").textContent=L.length?L.join("\\n"):"（空）";if(j.total!=null)document.getElementById("logs").title="拉取 "+L.length+" / 窗口 "+j.total}).catch(function(e){err("logs",e)})}' +
'function loadErr(){return g("errors").then(function(j){document.getElementById("errs").textContent=(j.lines||[]).length?j.lines.join("\\n"):"（无）";document.getElementById("errn").textContent=(j.lines||[]).length+" 条"}).catch(function(e){err("errors",e)})}' +
'function err(w,e){document.getElementById("st").textContent=w+"失败: "+e.message;document.getElementById("st").className="lg bad"}' +
'function loadAll(){loadSum().catch(function(){});loadLat().catch(function(){});loadLogs().catch(function(){})}' +
'if(K)loadAll();else document.getElementById("st").textContent="输入管理密钥后连接";' +
'setInterval(function(){if(K&&document.getElementById("auto").checked)loadAll()},15000);' +
'<\/script></body></html>';
function adminAuth(req, u) {
  if (!ADMIN_KEY) return false;
  const k = u.searchParams.get('key') || String(req.headers['x-admin-key'] || '');
  return !!k && safeEq(k, ADMIN_KEY);
}
function adminJson(res, code, o) { res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(o)); }
function jctl(n, since) {
  const args = ['-n', String(Math.min(500, Math.max(10, n | 0) || 200)), '--no-pager', '-u', 'videocall'];
  if (since) args.push('--since', String(since));
  return new Promise((resolve) => {
    const done = (err, out) => resolve(err ? '' : String(out).slice(-400000));
    execFile('sudo', ['-n', 'journalctl'].concat(args), { timeout: 4000 }, (e, o) => e ? execFile('journalctl', args, { timeout: 4000 }, done) : done(e, o));
  });
}
async function handleAdminApi(req, res) {
  const u = new URL(req.url, 'http://x');
  const ip = clientIp(req);
  if (rlHit('admin:' + ip, 120, 60000)) return adminJson(res, 429, { error: 'wait' });
  if (!adminAuth(req, u)) return adminJson(res, 404, { error: 'not found' }); // 不暴露端点存在性
  const sub = u.pathname.split('/')[3];
  try {
    if (sub === 'summary') {
      let online = 0, real = 0;
      for (const peers of rooms.values()) for (const m of peers.values()) { online++; if (isReal(m)) real++; }
      let idxM = 0; try { idxM = Math.round(fs.statSync(path.join(ROOT, 'index.html')).mtimeMs); } catch {}
      return adminJson(res, 200, {
        server: SERVER_ID, uptime: Math.round(process.uptime()), mem: Math.round(process.memoryUsage().rss / 1048576),
        rooms: rooms.size, online, bridgeUp: !!bridge, bans: ipBan.size, badpassIps: badpassCnt.size,
        capPassIps: capPassCnt.size, engine: 'volc', idxM,
      });
    }
    if (sub === 'latency') {
      const day = /^\d{4}-\d{2}-\d{2}$/.test(u.searchParams.get('date') || '') ? u.searchParams.get('date') : new Date().toISOString().slice(0, 10);
      let raw = ''; try { raw = fs.readFileSync(LAT_FILE, 'utf8'); } catch {}
      const lines = raw.split('\n').filter(Boolean).slice(-8000);
      const agg = new Map(); const samples = [];
      for (const ln of lines) {
        let o; try { o = JSON.parse(ln); } catch { continue; }
        if (!String(o.ts || '').startsWith(day)) continue;
        const key = (o.name || '?') + '|' + (o.room || '-') + '|' + (o.ip || '?');
        let a = agg.get(key); if (!a) { a = { name: o.name || '?', room: o.room || '-', ip: o.ip || '?', ws: { n: 0, sum: 0, max: 0 }, http: { n: 0, sum: 0, max: 0 }, last: '' }; agg.set(key, a); }
        const b = a[o.ev] || a.http; if (o.ev !== 'ws' && o.ev !== 'http') continue;
        b.n++; b.sum += o.ms | 0; b.max = Math.max(b.max, o.ms | 0); a.last = o.ts;
        samples.push({ ts: o.ts, ev: o.ev, name: o.name || '?', ms: o.ms | 0 });
      }
      return adminJson(res, 200, { day, users: [...agg.values()], samples: samples.slice(-600) });
    }
    if (sub === 'logs') {
      const grep = String(u.searchParams.get('grep') || '').slice(0, 60).toLowerCase();
      const since = /^\S{1,40}$/.test(u.searchParams.get('since') || '') ? u.searchParams.get('since') : '';
      const n = Math.min(500, Math.max(10, u.searchParams.get('n') | 0) || 200);
      const txt = await jctl(n, since);
      const lines = txt.split('\n').filter(Boolean);
      const shown = (grep ? lines.filter((l) => l.toLowerCase().includes(grep)) : lines).slice(-n);
      return adminJson(res, 200, { lines: shown, total: lines.length });
    }
    if (sub === 'errors') {
      const txt = await jctl(500, '');
      const lines = txt.split('\n').filter((l) => l.includes('[client:')).slice(-80).reverse();
      return adminJson(res, 200, { lines });
    }
  } catch (e) { return adminJson(res, 500, { error: e.message }); }
  adminJson(res, 404, { error: 'not found' });
}

// ---------- 静态文件 ----------
const server = http.createServer((req, res) => {
  // 英文站 /vn/en/* 经 nginx 剥掉 /vn 后到 node 是 /en/*：API 也要剥 /en 前缀，
  // 否则 api/poll、api/volc/token、api/version 在英文站全部 404（2026-12-06 实锤：英文站此前轮询兜底静默失效，只剩 WS 能用）
  if (req.url.startsWith('/en/')) req.url = req.url.slice(3);
  if (req.url.startsWith('/api/poll')) { handlePoll(req, res); return; }
  if (req.url.split('?')[0] === '/api/log') { handleLog(req, res); return; }
  if (req.url.split('?')[0] === '/api/volc/token') { handleVolcToken(req, res, new URL(req.url, 'http://x')); return; }
  if (req.url.split('?')[0] === '/api/invite') { handleInvite(req, res, new URL(req.url, 'http://x')); return; }
  if (req.url.split('?')[0] === '/api/captcha') { if (req.method === 'POST') capSolve(req, res); else capIssue(req, res); return; } // 滑块验证码：GET 出题 / POST 验码
  if (req.url.split('?')[0] === '/admin') { // 壳页同样门禁（12-12 业主定）：无正确 key 一律 404，目录不暴露
    const au = new URL(req.url, 'http://x');
    if (rlHit('admin:' + clientIp(req), 120, 60000)) { res.writeHead(429); return res.end(); }
    if (!adminAuth(req, au)) { res.writeHead(404); return res.end('Not Found'); }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }); return res.end(ADMIN_HTML);
  }
  if (req.url.split('?')[0].startsWith('/api/admin/')) { handleAdminApi(req, res); return; }
  if (req.url.split('?')[0] === '/api/version') { // 前端轮询：index.html 的 mtime，部署后旧页面自动刷新
    let v = 0; try { v = fs.statSync(path.join(ROOT, 'index.html')).mtimeMs; } catch {}
    res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Set-Cookie': 'vclog=' + logToken() + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200' }); // 顺带续 api/log 写入凭证（12-12 门禁）
    return res.end(JSON.stringify({ v: Math.round(v) }));
  }
  let p = decodeURIComponent(req.url.split('?')[0]);
  if (p === '/' || p === '/en' || p === '/en/') p = '/index.html'; // /video/en = 英文站入口（前端按路径切英文 UI）
  if (p.startsWith('/en/')) p = p.slice(3); // 英文站相对路径资源（SDK/wasm）落回同一 public 根：/en/volc/x → /volc/x（2026-12-06 修复：此前 404 导致英文站从未加载引擎 SDK）
  const file = path.join(ROOT, path.normalize(p));
  if (file !== ROOT && !file.startsWith(ROOT + path.sep)) { res.writeHead(403); return res.end('Forbidden'); } // R2/L-B：加 path.sep，堵 publicXXX 同前缀兄弟目录
  fs.readFile(file, (err, data) => {
    if (err) { res.writeHead(404); return res.end('Not Found'); }
    // SDK/wasm/js 文件名带版本号，缓存 30 天省掉每次 1.25MB 重下；index.html 仍 no-cache（前端 /api/version 轮询 mtime 自动刷新）
    const cc = /\.(js|wasm)$/i.test(file) ? 'public, max-age=2592000, immutable' : 'no-cache';
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', 'Cache-Control': cc });
    res.end(data);
  });
});

// ---------- WebSocket 信令 ----------
const wss = new WebSocketServer({ server });

wss.on('connection', (ws, req) => {
  ws._ip = req ? clientIp(req) : '?';
  // 联邦桥入口（SG 经 nginx /video/bridge 拨入，剥前缀后 node 见 /bridge）
  if (req && (req.url === '/bridge' || req.url.startsWith('/bridge?'))) {
    if (!BRIDGE_SECRET) { ws.close(); return; }
    ws.once('message', (raw) => {
      let h; try { h = JSON.parse(raw); } catch { ws.close(); return; }
      if (h.t !== 'hello' || h.secret !== BRIDGE_SECRET) { ws.close(); return; }
      if (bridge && bridge !== ws) { try { bridge.close(); } catch {} }
      bridge = ws;
      console.log('[bridge] accepted from', h.server);
      ws.on('message', onBridgeMsg);
      bridgeKeepalive(ws);
      ws.on('close', () => { if (bridge === ws) bridgeDown(); });
      ws.on('error', () => {});
      bridgeResync();
    });
    return;
  }

  let ctx = null; // {room, clientId}

  ws.on('message', (raw) => {
    let msg;
    try { msg = JSON.parse(raw); } catch { return; }

    if (msg.type === 'auth') {
      // auth 不带房间号，密码暂存，真正校验挪到 join（按房间查 ROOM_PASS，见 checkPass）
      ws._pass = String(msg.password || '');
      if (ws.readyState === 1) ws.send(JSON.stringify({ type: 'auth-ok' }));
      return;
    }

    if (msg.type === 'join') {
      if (ctx) return; // 一个连接只能加入一次（join 失败不算加入，过码后可在同一连接重试）
      const berr = banGate(ws._ip, msg.ctk); if (berr) { ws.send(JSON.stringify({ type: 'auth-fail', error: berr })); return; }
      if (rlHit('join:' + ws._ip, 12, 60000)) { ws.send(JSON.stringify({ type: 'auth-fail', error: 'wait' })); return; }
      // 密码或有效邀请令牌二选一（令牌无状态自校验、1 小时失效、绑定房间，跨机可验）
      let passOk = checkPass(msg.room, ws._pass);
      if (!passOk && msg.invite) {
        if (checkInvite(msg.invite, roomKey(msg.site, msg.room))) passOk = true;
      }
      if (!passOk) { banNote(ws._ip); ws.send(JSON.stringify({ type: 'auth-fail', error: 'badpass' })); return; }
      const r = joinRoom('ws', { ws }, msg.room, msg.name, msg.lang, msg.dst, msg.site, msg.fp, msg.rtc);
      if (r.error) { ws.send(JSON.stringify({ type: 'auth-fail', error: r.error })); return; }
      ctx = { room: r.room, clientId: r.clientId, member: r.member };
      ws.send(JSON.stringify({ type: 'joined', room: r.room, clientId: r.clientId, peers: r.peers, rtc: r.rtc, nuid: r.member.nuid, stk: r.member.stk, ntk: r.member.ntk, hist: histGet(r.room, r.member.fp), isHost: !!r.member.isHost }));
      return;
    }

    if (!ctx) return;
    if (msg.type === 'leave') { leaveRoom(ctx.room, ctx.clientId); ctx = null; return; }
    if (msg.type === 'act') { if (ctx.member) ctx.member.lastAct = Date.now(); return; } // ③ app 级心跳（JS 冻结即停发）
    if (msg.type === 'lang') { // 12-11 业主：通话中改语言——更新成员 lang/dst（ASR 引擎与翻译方向按 member.lang 逐句取，下一句即生效）
      if (ctx.member) {
        const ml2 = ['id', 'en', 'vi'].includes(msg.lang) ? msg.lang : 'zh';
        ctx.member.lang = ml2;
        ctx.member.dst = ['id', 'en', 'zh'].includes(msg.dst) ? msg.dst : (ml2 === 'id' || ml2 === 'en' ? 'zh' : 'id');
        bridgeSend({ t: 'member-lang', room: ctx.room, id: ctx.clientId, lang: ml2 }); // 跨机同步：对端机的代理 lang 也要真，否则英文站"中文→对方所选"用旧语言
        console.log(`[lang] ${ctx.room} ${ctx.clientId} → ${ml2}`);
      }
      return;
    }
    if (msg.type === 'asr') { handleAsr(ctx.room, ctx.member, msg); return; }
    if (['offer', 'answer'].includes(msg.type)) console.log(`[relay] ${ctx.room} ${msg.type} ${ctx.clientId}→${msg.to}`);
    relay(ctx.room, ctx.clientId, msg.to, msg);
  });

  ws.on('pong', () => {
    const m = ctx && ctx.member; if (!m) return;
    m.dead = false;
    if (m._pt) { // 时延记录：每成员 ~60s 采一条（ping 本身 25s 一轮）
      const rtt = Date.now() - m._pt; m.rtt = rtt;
      const now = Date.now();
      if (!m._lr || now - m._lr > 60000) { m._lr = now; latLog({ ev: 'ws', room: ctx.room, name: m.name, fp: m.fp, ip: ws._ip, ms: rtt }); }
    }
  });
  ws.on('close', () => { if (ctx) leaveRoom(ctx.room, ctx.clientId); });
  ws.on('error', () => { if (ctx) leaveRoom(ctx.room, ctx.clientId); });
});

server.listen(PORT, HOST, () => {
  const nets = Object.values(os.networkInterfaces()).flat().filter(Boolean);
  const ipv4 = nets.filter((n) => n.family === 'IPv4' && !n.internal).map((n) => n.address);
  console.log(`视频通话服务已启动:`);
  console.log(`  本机:   http://localhost:${PORT}`);
  for (const ip of ipv4) console.log(`  局域网: http://${ip}:${PORT}`);
});
