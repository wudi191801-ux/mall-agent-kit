# 更新日志（CHANGELOG）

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
