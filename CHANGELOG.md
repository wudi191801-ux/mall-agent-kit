# 更新日志（CHANGELOG）

## v2.4 (2026-12-16)

### 客户 `send` 防假 200 兜底（彻底封死最后一个缺口）
- **新增 Hub 回包形状校验（`KfhRelayCore.isValidHubSendResponse` / `kfh_mem.jsp` 同款实现）**：
  - 客户发送接口（`newOnlinechat!send.action`）走总控后，不再仅凭 `404/5xx/不可达` 判断失败，而是对总控回包做完整形状校验：
    1. HTTP 状态码必须为 `2xx`；
    2. 响应体必须为完整 JSON 对象（`{...}`，拦截 HTML 挑战页/网关错误页/截断包）；
    3. 必须含业务 `"code"` 字段，且值不属于门面鉴权/网关拦截码（`401` / `403` / `404` / `405` / `407` / `429` / `500` / `502` / `503` / `504`）。
  - 任意一项不通过时，**立即放弃总控假包**，用缓存的请求体（`≤64KB`）无缝重放本机原生 Tomcat 链路，同时异步通知总控补记旁观消息（响应头标记 `X-Kfh-Relay: failopen-shape:<site>` 或 `failopen:<site>`），确保消息必落原生库、客户永不看到假会话过期。
  - **接管/AI 零误伤**：`TAKEOVER` / `AI_AUTO` 模式下总控返回 `HTTP 200` + `{"code":"0","msg":null,"data":null}`，完全通过形状校验，不会误重放到原站。
- **三路线同步覆盖**：`KfhValve.java`（JAR Valve）、`KfhRelayFilter.java`（JAR Filter）、`kfh_mem.jsp`（JSP 内存版）全部同步落地；同时 `KfhValve` 中 `handleCustomerSendWithFailOpen` 兜底退回原生 `getNext().invoke()`。

---

## v2.3 (2026-12-16)

### 核心修复与全路线同步
- **JAR 回环异常兜底修正（`KfhValve.java`）**：`handleLocalFirstOverlay` 失败或抛异常时**直接回退原生 `getNext().invoke()`**，绝不再落回旧版 v2.1 hub-first 分流路径。
- **`send` 写接口全面加固（`KfhValve.java`、`KfhRelayFilter.java`、`kfh_mem.jsp`）**：
  - **原客服发消息（`newAdminOnlineChatAction!send.action`）改为纯 write-through**：原生 Tomcat 先落库并立即写回浏览器（响应头 `X-Kfh-Relay: writethrough:<site>`，零转圈/零门面 401 风险），同时后台守护线程池异步 `POST /agent/overlay` 同步记录到总控并触发换址/审核规则。
  - **客户发消息（`newOnlinechat!send.action`）缓存化 fail-open**：对 ≤64KB 的 POST body 先缓存到内存，优先走总控以保证接管/AI 拦截生效；若总控不可达/熔断或返回 404/5xx，直接用缓存 body 回放原生 Tomcat（响应头 `X-Kfh-Relay: failopen:<site>`）并异步通知总控补记，彻底杜绝门面机吞消息。
  - **读接口支持带 body 的小 POST（≤64KB）**：`list` / `unread` / `channelBlockchain` / `rechargeBlockchain!list` 的 POST-with-body 请求同样进入 Local-First Overlay。
- **`KfhRelayFilter` 全面同步 v2.3**：原 Filter 路线不再停留在 v2.1，完整同步 Local-First Overlay、原客服 write-through、客户 send 缓存化 fail-open、`KfhPushWorker` 推送与反向心跳，以及 `BufResp.sendRedirect` 覆写。
- **JAR 回环请求头 & 响应头完整透传（`KfhValve.java`）**：
  - 请求侧透传全部端到端请求头（`Authorization`、`Token`、`Cookie`、自定义头等，自动过滤 hop-by-hop 头），兼容 Header 鉴权型商城分支；
  - 响应侧回传原生 `Set-Cookie`、`Vary`、`Cache-Control` 及自定义头，避免会话刷新 Cookie 丢失。
- **Overlay 体积上限与 chunked POST 边界保护**：
  - 响应体超过 `512KB` 时跳过叠加直接回原生（`X-Kfh-Relay: local-large:<site>`），避免大消息列表轮询造成带宽风暴；
  - `Content-Length < 0`（chunked POST）不再误判为无 body 放进 local-first。

---

## v2.2 (2026-12-16)

### 架构升级（彻底解决 401 门面站 / WAF / 内网隔离站）
- **读接口「本机先执行 + 总控只做叠加」（零回源）**：
  - 覆盖 `newOnlinechat!list.action`、`newOnlinechat!unread.action`、`channelBlockchain!{list,getBlockchainName}.action`、`rechargeBlockchain!list.action`。
  - **JSP 版（`kfh_mem.jsp`）** 使用标准 `HttpServletResponseWrapper` 在原生 Tomcat 内部先拿到真实 JSON，再出网 `POST /agent/overlay` 交由总控叠加工作台消息/拦截/换址/本地充值单。
  - **JAR 版（`KfhValve.java`）** 使用本机 `127.0.0.1:<localPort>` 轻量回环直取原站真实 JSON（带 `X-Kfh-Pass` 直通与客户端 `Cookie` 透传），无需依赖 Tomcat 内部 Response 反射或 Servlet 3.1 `WriteListener`，**原生兼容 JDK 8 / 11 / 17 / 21 与 Tomcat 7 / 8 / 8.5 / 9**。
  - **零感知降级兜底**：无论总控超时、熔断还是返回非 200，被控端均直接将本机已拿到的原站真实 JSON 写回客户端（响应头 `X-Kfh-Relay: local-fallback:<site>`），客户永不看到假错误或消息被吞；正常叠加时响应头为 `X-Kfh-Relay: overlay:<site>`。

---

## v2.1 (2026-12-15)

### 新增功能
- **首次挂载主动全量推送（Agent → Hub）**：新增 `KfhPushWorker.java`（JAR 版）与 `startPushAndPollWorker`（JSP 版），挂载 3 秒后在低优先级后台守护线程中分批限速推送全量会话列表（最多 1000 条）、前 200 个活跃会话近期聊天记录（每会话最近 100 条）以及近期充值记录（最多 1000 条），彻底解除对目标站公网可回连的强依赖。
- **轻量反向心跳与任务通道**：每 15 秒自动向总控发送 `GET /agent/poll` 上报真实在线心跳（无任务返回 `204`），公网直连受阻（404 / WAF / 反代）时可通过反向任务队列执行历史拉取、充值查询、内网直连上分与开关控制。
- **挂载结束同步自检输出**：JAR 版与 JSP 版安装完成后立即执行同步自检，打印机器可读的 `=== SELF-CHECK ===` 与 `VERIFY_RESULT=PASS`（含 `MOUNT`、`DATASOURCE`、`REVERSE_HEARTBEAT`），方便自动化 Agent 明确判定安装结果。
- **JSP 版自动摘除旧 JAR Valve**：`kfh_mem.jsp` 新增 `removeKfhValves()`，在 `act=add` / `act=del` 时自动反射摘除 Pipeline 中的旧 `kfh.KfhValve`，即使 `/tmp/.java_pid*` 丢失也能无重启热切换。

### 兼容性与稳定性修复
- **充值表动态列适配**：`KfhHistoryHandler.java` 与 `kfh_mem.jsp` 改为 `SELECT r.*` + `ResultSetMetaData` 动态判列，解决部分旧版商城（如 `v7src`）缺少 `IS_THIRD_PARTY` 等字段导致的 `SQLSyntaxErrorException`。
- **原站后台客服表放行**：`P_ADMIN` 路由正则收窄为仅拦截 `newAdminOnlineChatAction!send.action`，放行 `getChatToken` / `userlist` / `list` / `unread` 走原生 Tomcat，避免登录态丢失或客服表卡死。
- **CDN 压缩体兜底还原**：`KfhRelayCore.java` 与 `kfh_mem.jsp` 支持从 `X-Kfh-Json` 响应头解码 Base64 原文，防止中间代理压缩导致原站前端 `$.parseJSON` 异常。
- **JSP 编译歧义修复**：`kfh_mem.jsp` 中明确使用 `java.sql.Timestamp` 与 `java.util.Date` 全限定名，修复 Tomcat 9 下的通配导入冲突。

---

## v2.0 (2026-12-12)
- 新增零 `admin_token` 数据库直读接口 `/api/_kfh_history`（支持 `userlist`、`messages`、`resolve_token`、`recharges`，统一 `Asia/Shanghai` 时区）。
- 新增 JDK 8 `KeepAliveCache` 死锁防护（强制 `Connection: close` + 单例 `SSLContext`）、并发上限（`MAX_IN_FLIGHT=32`）、熔断器（连续失败 3 次熔断 15 秒自动 fail-open）与 `X-Kfh-Relay` 回环防护。
- `KfhAgent.premain` 启动扫描延长至 90 秒，确保慢启动多 Context 完整挂载。
