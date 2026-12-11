# 视频通话 · 实时翻译字幕（自托管）

一个**单人开发者自托管**的网页视频通话应用：打开网页 → 输入房间号+密码 → 与另一人视频通话，全程带**实时语音识别 + 翻译字幕**（中文 / English / Bahasa Indonesia / Tiếng Việt 互译）。

不装任何客户端、不注册账号，发个链接就能用。适合和海外亲友跨语言视频。

**技术栈**：音视频通话 = **火山引擎 RTC**（实时音视频，SFU 中转）；语音识别 = **讯飞开放平台**实时语音识别（中文 IAT 流式听写 + 国际站多语种）；翻译 = **DeepSeek 官方大模型** API。AI 管线的选型、提示词规则与延迟治理详见 [AI 说明文档](AI.md)。

## 特性

- **房间号 + 密码**进入，房间之间完全隔离；支持免密邀请链接（服务端签发 1 小时短时令牌，不暴露密码）
- **实时翻译字幕**：说你的语言，对方看到译文气泡（对话实录面板，双方可见、可回溯）
- **房主机制**：首先进房者为房主；房主离开 2 分钟内未返回则房间解散，客人自动回大厅
- **房间实例 1 小时封顶**：到点强制解散回大厅（防脚本挂机无限占房），重新建房即新计时（`VC_ROOM_MAX_MS` 可调）
- **媒体走第三方 RTC SFU**（火山引擎 RTC），信令走自建服务器；1 对 1 与多人均可
- **计费治理**（SFU 按在房时长计费）：懒加入（有人才入会）、独退/重连退/后台退频道、静音看门狗（音量检测防冻结空挂）、空闲自动挂断、服务端踢僵尸（BanRoomUser）
- **断线自动重连**（指数退避），烂线路下字幕通道优先保活
- **摄像头翻转**（前/后，引擎内换轨 ~2s 不黑屏）、**主画面互换**（1对1 点小窗把自己/对方切大窗，微信式）、自绘镜像（仅本地显示层）
- **双机联邦**（可选）：两台服务器互通房间成员，跨地域就近接入，媒体共用同一 SFU 频道
- **长轮询信令兜底**：WebSocket 被中间设备破坏时自动切换
- 界面四语言：中 / 英 / 印尼 / 越；云端对话历史按**参与设备指纹**归属回放——当时在场的设备可恢复，房间号被复用/新人进房看不到旧对话

## 架构

```
浏览器 ──HTTPS──> nginx ──/video/──> Node (server.js)
                   │                    ├─ WS 信令（房间/成员/字幕转发）+ 长轮询兜底
                   │                    ├─ 静态页面 public/
                   │                    ├─ ASR：讯飞 IAT/国际站（服务端转发 PCM）
                   │                    ├─ 翻译：DeepSeek（兜底 NiuTrans/Spark）
                   │                    └─ RTC token 签发 + 僵尸踢除（火山 OpenAPI）
                   └─ 媒体：浏览器 ⇄ 火山引擎 SFU（直连，不过你的服务器）
```

单文件后端（`server.js`，零框架、仅依赖 `ws`）+ 单文件前端（`public/index.html`，零构建）。

## 快速开始（本地开发）

```bash
npm install
cp .env.example .env   # 至少配 RTC 引擎与 ASR/翻译的 key，见下
node server.js
# 打开 http://localhost:3000 （本地 HTTP 可用摄像头，但跨机测试必须 HTTPS）
```

不配任何 key 也能启动：房间/信令/页面正常，仅无媒体中转与字幕。

### 放置 RTC SDK

媒体引擎为**火山引擎 RTC（VolcEngineRTC）**，SDK 由官方分发、不随本仓库打包。获取方式（任选其一）：

- **官方 GitHub 仓库**：<https://github.com/volcengine/VolcEngineRTC>（Web 端示例见 [`Web/`](https://github.com/volcengine/VolcEngineRTC/tree/main/Web)，其 `QuickStart_Demo` 的 `lib/` 内含 SDK 本体与集成示例）
- **npm**：`npm i @volcengine/rtc`，取其 UMD 构建（`window.VERTC`）
- **官方文档**：<https://www.volcengine.com/docs/6348>（Web SDK 集成 / API 参考 <https://www.volcengine.com/docs/6348/70010>）

本项目前端按 `public/volc/volc-rtc.min.js` 这个路径动态加载 UMD 构建（`window.VERTC`），把上面拿到的 SDK 文件放到该位置即可：

| 引擎 | 文件（UMD 构建） | 放置位置 |
|---|---|---|
| 火山 VERTC | [VolcEngineRTC](https://github.com/volcengine/VolcEngineRTC) / [@volcengine/rtc](https://www.npmjs.com/package/@volcengine/rtc) | `public/volc/volc-rtc.min.js` |

### 申请密钥

- **火山引擎 RTC**：控制台创建「全球」应用 → AppID/AppKey；RAM 用户 AK/SK（用于服务端踢人 API）
- **讯飞开放平台**：中文 IAT 流式听写 + 国际站短语音（印尼语等）
- **DeepSeek**：翻译通道 `DS_API_KEY`

全部环境变量含义见 [.env.example](.env.example)。

## 生产部署

1. `npm install --production`，用 systemd 托管（推荐把密钥放 drop-in env，不落盘代码）：

   ```ini
   # /etc/systemd/system/videocall.service
   [Unit]
   Description=Video Call (signaling + static)
   After=network.target
   [Service]
   WorkingDirectory=/opt/video-call
   ExecStart=/usr/bin/node server.js
   Restart=always
   Environment=PORT=3000 HOST=127.0.0.1
   # 其余密钥放 /etc/systemd/system/videocall.service.d/env.conf
   [Install]
   WantedBy=multi-user.target
   ```

   进程已实现 SIGTERM 优雅退出（落盘→掐连接→秒退），`systemctl restart` 毫秒级完成。

2. nginx 反代 + TLS（摄像头/麦克风要求 HTTPS）：

   ```nginx
   location /video/ {
     proxy_pass http://127.0.0.1:3000/;
     proxy_http_version 1.1;
     proxy_set_header Upgrade $http_upgrade;      # WebSocket
     proxy_set_header Connection "upgrade";
     proxy_read_timeout 300s;
   }
   ```

3. 多站点前缀（可选）：路径以 `/en` 结尾时前端自动切换为英文站（独立房间命名空间，与主站互不相通）。

## 双机联邦（可选）

两台服务器互通房间：拨号侧配 `BRIDGE_URL=wss://<对端>/video/bridge`，两侧配同一个 `BRIDGE_SECRET`。成员列表经桥同步，媒体仍共用同一 SFU 频道；桥断开时两台各自本地通话不受影响。邀请令牌用 `BRIDGE_SECRET` 无状态签名，跨机可验。

## 安全设计

- 密码只在 join 时校验，不下发；**1 分钟内错 6 次口令 → 该 IP 拉黑 1 小时**（期间连正确密码也拒），并弹**自研滑块验证码**（服务端出随机缺口 SVG 题、验位置+答题时长+轨迹采样、题目一次性消费），过码立即解封；另有进房尝试 12 次/分钟、出题 5 次/分钟兜底限流
- 会话密钥 `stk`/`ntk`：WS 鉴权后签发，后续敏感接口（RTC token、轮询）绑定校验
- RTC token 由服务端按用户签发、绑定 uid、短时效；客户端永不接触 AppKey
- 邀请链接令牌无状态自校验（HMAC + 过期时间），1 小时失效，不暴露房间密码
- 全线上限 `VC_MAX_ONLINE`（重连豁免只在本房间内判定，防同设备跨房刷名额）、请求体上限、日志限流、静态路径穿越防护、安全响应头
- 限流按真实 IP 计数：只信反代覆盖式写入的 `X-Forwarded-For` 末段 / `X-Real-IP`，客户端自带伪造头无效（需 nginx `proxy_set_header X-Real-IP $remote_addr`）
- 口令/HMAC 常数时间比较（`timingSafeEqual`）；邀请令牌密钥缺失时直接禁用功能而非回退公开默认值
- ASR 音频每成员令牌桶（2MB/分钟），防进房脚本狂发音频块烧光识别额度
- 媒体不过你的服务器（SFU 直连），服务端只转发信令与字幕文本

## 目录

```
server.js            # 全部后端（信令/静态/ASR/翻译/token/联邦/踢人）
public/index.html    # 全部前端（UI/RTC/字幕/翻转/历史）
AI.md                # AI 说明文档（ASR/翻译选型、提示词规则、延迟治理、隐私）
.env.example         # 环境变量清单
package.json         # 依赖仅 ws
```

## License

[MIT](LICENSE) © getinghao
