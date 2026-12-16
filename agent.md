# USDT 商城被控端（Tomcat / JDK 8+）Agent 接入与改造指南

本文档面向负责部署与二次适配的 AI Agent，说明如何使用本目录中的 **JAR 注入版** 与 **JSP 内存版** 完成目标商城接入、验收，以及遇到不同版本商城时如何修改源码并重新编译。

> **安全与边界说明**：本文档不包含任何真实服务器地址、密钥或凭证，执行前请由操作方提供 `<HUB_ORIGIN>`、`<ENROLL_KEY>` 等占位参数。

---

## 一、目录与产物说明

- `build/kfh-agent.jar`：预编译成品 JAR（适配 Tomcat 7 / 8 / 8.5 / 9，`javax.servlet`，JDK 8+）。
- `kfh_mem.jsp`：单文件 JSP 内存装配版（与 JAR 版功能同步，无需落盘 JAR，适合不便使用 Attach/启动参数的环境）。
- `src/kfh/`：JAR 版完整 Java 源码（共 8 个文件）：
  - `KfhAgent.java`：入口（支持 `main` 动态 Attach、`premain` 启动参数挂载、`agentmain` 热加载与 `act=del` 卸载；`premain` 会持续扫描 90s 以覆盖慢启动多 Context）。
  - `KfhEnroll.java`：挂载前向总控 `/agent/register` 完成握手校验并获取一机一密 `secret`（校验失败直接中止，不触碰目标 JVM）。
  - `KfhValve.java`：Tomcat Context Pipeline Valve 适配器，分发控制/历史/上分端点、Local-First 读叠加（完整透传端到端请求/响应头）、原客服 write-through 与客户 send 缓存化 fail-open。
  - `KfhRelayFilter.java`：Servlet Filter 适配器（常规 `web.xml` / 内存 Filter 路线，已与 Valve / JSP 同步至 v2.3 全量能力）。
  - `KfhRelayCore.java`：核心路由正则、回环防护、并发上限（`MAX_IN_FLIGHT=32`）、熔断器（连续失败 3 次熔断 15s 自动 fail-open）、`512KB` overlay 体积上限与异步上报线程池。
  - `KfhHistoryHandler.java`：通过 Spring `DataSource` 直读原站数据库（零 `admin_token` 依赖），提供 `userlist`、`messages`、`resolve_token`、`recharges` 四类查询，时间统一格式化为 `Asia/Shanghai`。
  - `KfhCreditHandler.java`：反射定位目标站钱包/账变 Service，完成内网直连上分。
  - `KfhPushWorker.java`：首次挂载全量分批推送 + 15s 轻量反向心跳与任务轮询。
- `_libs/`：编译期依赖（`servlet-api.jar`、`catalina.jar`、`coyote.jar`、`tomcat-api.jar`、`tomcat-util.jar`、`tomcat-juli.jar`）。
- `build.sh` / `build.ps1`：Linux / Windows 一键编译脚本（`-source 8 -target 8`）。

---

## 二、两种接入方式（二选一，切勿同一 Tomcat 同时挂载）

执行前需确认以下占位参数（均由操作方提供或从目标环境探测）：
- `<HUB_ORIGIN>`：总控接收端地址（如 `https://your-receiver.example`）
- `<ENROLL_KEY>`：总控接入校验码
- `<TARGET_API_URL>`：总控可从公网回连到目标商城前端 API 的地址（如 `https://target-mall.example/wap`，切勿填 `127.0.0.1`）
- `<TARGET_ADMIN_URL>`：总控可从公网回连到目标商城后台的地址（如 `https://target-mall.example/admin`）
- `<SITE_ID>` / `<SITE_NAME>`：站点唯一标识与显示名（可选，留空由总控自动生成）

### 方式 A：JAR 热挂载与持久化（推荐）

1. **探测目标环境**
   ```bash
   PID=$(pgrep -f '[o]rg.apache.catalina.startup.Bootstrap' | head -n 1)
   TOOLS=$(find /usr/lib/jvm /usr/java /opt -name tools.jar 2>/dev/null | head -n 1)
   ```
   将 `build/kfh-agent.jar` 放到目标机目录（如 `/opt/kfh/kfh-agent.jar`），并确保 Tomcat 运行用户具备读权限。

2. **不停机动态热挂载**
   ```bash
   java -cp "$TOOLS:/opt/kfh/kfh-agent.jar" kfh.KfhAgent "$PID" \
     "hub=<HUB_ORIGIN>;insecure=1;key=<ENROLL_KEY>;api=<TARGET_API_URL>;admin=<TARGET_ADMIN_URL>;site=<SITE_ID>;name=<SITE_NAME>"
   ```
   确认命令行同时输出 `ENROLL_OK` 与 `INSTALL_OK` 即表示握手与挂载成功。

3. **重启持久化（可选，切勿随意重启正在运行的生产进程）**
   在 Tomcat 启动脚本（如 `catalina.sh` 或 systemd unit）的 `CATALINA_OPTS` 中追加：
   ```bash
   -javaagent:/opt/kfh/kfh-agent.jar=hub=<HUB_ORIGIN>;insecure=1;key=<ENROLL_KEY>;api=<TARGET_API_URL>;admin=<TARGET_ADMIN_URL>;site=<SITE_ID>;name=<SITE_NAME>
   ```

4. **热卸载（1 秒恢复原生直通）**
   ```bash
   java -cp "$TOOLS:/opt/kfh/kfh-agent.jar" kfh.KfhAgent "$PID" "act=del"
   ```

> **重要提醒**：严禁在清理临时文件时删除 `/tmp/.java_pid<PID>`！该 socket 文件一旦被删，当前 Tomcat 进程在不重启前将无法再次执行 JVM Attach；若不幸误删，可直接改用下方 **方式 B（JSP 内存版）**，新版 `kfh_mem.jsp` 会在挂载时自动摘除内存中的旧 `kfh.KfhValve` 并无缝切换为新版 Filter，无需重启 Tomcat。

---

### 方式 B：JSP 内存装配（纯内存 Filter，不落盘 JAR）

> 注意：内存 Filter 随 Tomcat 进程存活，Tomcat 重启后需重新触发挂载。

1. **上传到任一可执行 JSP 的 Context 目录**（通常是 `/wap` 对应的 `api/` 根目录，如 `<WEBAPP_API_DIR>/kfh_mem.jsp`），属主保持与 Tomcat 运行用户一致。
2. **本机触发自动握手与装配**（对参数做 URL 编码）：
   ```bash
   curl -s -m 15 "http://127.0.0.1:<TOMCAT_PORT>/wap/kfh_mem.jsp?hub=<HUB_ORIGIN>&key=<ENROLL_KEY>&api=<TARGET_API_URL>&admin=<TARGET_ADMIN_URL>&site=<SITE_ID>&name=<SITE_NAME>&insecure=1"
   ```
   确认输出包含 `ENROLL_OK` 以及 `/wap`、`/admin` 等 Context 的 `OK` 列表。
3. **立即清理磁盘临时文件**（装配完成后 Filter 已驻留内存，必须删除 `.jsp` 防止未授权访问）：
   ```bash
   rm -f <WEBAPP_API_DIR>/kfh_mem.jsp
   ```
4. **查看状态 / 卸载**（仅在临时放回 `.jsp` 时调用）：
   - 查看状态：`?act=list`
   - 内存卸载：`?act=del`

---

## 三、接入后自检验收清单（明确判定是否装好）

新版（`v2.4`）在挂载结束时会自动执行同步自检并打印 `=== SELF-CHECK ===`，读接口采用「本机先执行 + `/agent/overlay` 零回源叠加」（支持 GET 与 ≤64KB POST，响应超 512KB 自动跳过叠加），原客服发消息采用纯 write-through，客户发消息支持 ≤64KB body 缓存化 fail-open 与 Hub 回包形状校验（防假 200 / `code=401,403...` 吞消息）。**安装 Agent 只需核对以下两项即可 100% 确认安装成功**：

1. **挂载输出必须包含 `VERIFY_RESULT=PASS`**：
   - **JAR 版**：输出同时包含 `ENROLL_OK`、`INSTALL_OK`、`REVERSE_HEARTBEAT=OK (HTTP 204)`、`VERIFY_RESULT=PASS`（兼容 JDK 8 / 11 / 17 / 21 与 Tomcat 7 / 8 / 8.5 / 9；JDK 11+ 可直接 `java -jar` 无需 `tools.jar`）。
   - **JSP 版**：输出同时包含 `ENROLL_OK`、`MOUNT=OK contexts>=1`、`DATASOURCE=OK`、`REVERSE_HEARTBEAT=OK (HTTP 204)`、`VERIFY_RESULT=PASS`。
   - 挂载成功后约 3~15 秒内，组件会在后台自动分批把全量会话表、近期聊天记录、近期充值记录主动推送到总控，并维持每 15 秒一次的反向心跳（即使目标站公网 404/WAF 挡住总控直连，反向通道依然可用）。
2. **本机确认流量分流命中与后台直通**：
   ```bash
   # 预期：HTTP 200，响应头包含 X-Kfh-Relay: overlay:<SITE_ID>（或 hit:<SITE_ID>）
   curl -i -s -m 8 "http://127.0.0.1:<TOMCAT_PORT>/wap/api/newOnlinechat!unread.action"

   # 预期：直接走原生 Tomcat（响应头不含 X-Kfh-Relay），避免原后台客服表卡死
   curl -i -s -m 5 "http://127.0.0.1:<TOMCAT_PORT>/admin/public/newAdminOnlineChatAction!getChatToken.action"
   ```
3. **（可选）本机验证内网直读通道**（携带总控下发的 `<SITE_SECRET>`）：
   ```bash
   curl -s -m 5 -H "X-Kfh-Pass: <SITE_SECRET>" "http://127.0.0.1:<TOMCAT_PORT>/wap/api/_kfh_ctrl?op=status"
   ```
   > 只要第 1 项 `VERIFY_RESULT=PASS`（含 `REVERSE_HEARTBEAT=OK`）和第 2 项 `X-Kfh-Relay: hit:<SITE_ID>` 均通过，即代表安装彻底成功，无需纠结公网 `_kfh_ctrl` 是否被 Nginx/WAF 拦成 404。

---

## 四、后续如何按目标站差异修改与编译

不同商城分支可能存在路由前缀、数据库表结构或 Service 类名差异。修改时**必须保持 JAR 版（`src/kfh/*.java`）与 JSP 版（`kfh_mem.jsp`）逻辑同步**。

### 1. 接口路由或 Context 路径不同
- **修改位置**：`src/kfh/KfhRelayCore.java`（顶部正则）与 `kfh_mem.jsp`（顶部正则）。
- **关键正则**：
  - `P_CUSTOMER`：客户聊天接口（默认 `^/(?:wap/)?api/newOnlinechat!(?:send|list|unread)\.action$`）
  - `P_ADMIN`：原后台客服回复接口（**务必只匹配 `send.action`**，即 `^/(?:admin/)?public/newAdminOnlineChatAction!send\.action$`；不要放宽到 `getChatToken` / `userlist` / `list` / `unread`）
  - `P_RECHARGE`：充值下单与订单查询（默认 `^/(?:wap/)?api/rechargeBlockchain!(?:recharge|list|get)\.action$`）
  - `P_PAYCHANNEL`：充值通道与地址下发（默认 `^/(?:wap/)?api/channelBlockchain!(?:list|getBlockchainName)\.action$`）

### 2. 数据库表名或字段名不同
- **修改位置**：`src/kfh/KfhHistoryHandler.java` 与 `kfh_mem.jsp` 中的 `handleHistory()`。
- **涉及表**：
  - 聊天会话与消息：`T_MESSAGE_USER`、`T_ONLINECHAT_MESSAGE`
  - 用户与登录态：`PAT_PARTY`、`T_TOKEN`
  - 充值订单：`T_RECHARGE_BLOCKCHAIN_ORDER`
- **注意**：时间戳统一按 `TimeZone.getTimeZone("Asia/Shanghai")` 输出 `yyyy-MM-dd HH:mm:ss`；JSP 版中严禁直接写裸类名 `Timestamp` 或 `Date`（与 `java.security.*` / `java.util.*` 冲突），必须写全限定名 `java.sql.Timestamp` 和 `java.util.Date`。

### 3. 内存上分 Service 签名不同
- **修改位置**：`src/kfh/KfhCreditHandler.java` 与 `kfh_mem.jsp` 中的 `handleCredit()`。
- 通过 Spring `WebApplicationContext` 查找目标钱包/账变 Bean，反射调用加款与流水记录方法。

### 4. 严禁移除的稳定性与防死锁保护
修改转发逻辑时，必须完整保留以下机制，否则高并发或上游波动可能拖垮宿主 Tomcat：
- **防 JDK 8 `KeepAliveCache` 死锁**：每次 `HttpURLConnection` 必须设置 `Connection: close`，并复用静态单例 `SSLContext` / `SSLSocketFactory`。
- **防回环**：转发时强制携带 `X-Kfh-Relay: 1`；入口检测到 `X-Kfh-Relay` 或有效 `X-Kfh-Pass` 时直接放行原生链路。
- **并发与熔断**：保留 `MAX_IN_FLIGHT = 32`、连续失败 3 次熔断 15 秒自动 fail-open、连接超时 ≤ 3s、读取超时 ≤ 8s。
- **防代理压缩篡改**：保留 `X-Kfh-Json` 响应头 Base64 解码兜底逻辑，避免中间 CDN 对文本响应体做异常压缩导致原站前端 `$.parseJSON` 报错。

### 5. 重新编译打包
- **Linux / macOS**：
  ```bash
  bash build.sh
  # 或指定目标机 Tomcat lib 目录：
  bash build.sh /path/to/tomcat/lib
  ```
- **Windows (PowerShell)**：
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\build.ps1
  ```
- 产物生成在 `build/kfh-agent.jar`（目标字节码版本固定为 JDK 8）。

---

## 五、可直接交接给 AI Agent 的任务提示词模板

```markdown
你现在需要将本机运行的 USDT 商城（Tomcat / JDK 8+）接入到总控平台。当前目录已提供完整源码与编译脚本，请先阅读 `agent.md`。

### 接入参数（由人工填入）
- 总控接收地址 `hub`：`<HUB_ORIGIN>`
- 接入校验码 `key`：`<ENROLL_KEY>`
- 本机公网 API 地址 `api`：`<TARGET_API_URL>`
- 本机公网后台地址 `admin`：`<TARGET_ADMIN_URL>`
- 站点标识 `site` / 显示名 `name`：`<SITE_ID>` / `<SITE_NAME>`
- 指定方式：`JAR 版` 或 `JSP 版`（二选一，不可同时挂载）

### 执行要求
1. 探测本机 Tomcat PID、端口、Context 路径以及实际接口/数据库表结构。
2. 若本机路由或表字段与默认源码一致，直接使用现成产物；若存在差异，按 `agent.md` 第四节修改源码（同步修改 JAR/JSP）并重新编译，严禁移除防回环、熔断与 `Connection: close` 保护。
3. 执行挂载并确认出现 `ENROLL_OK`；若使用 JSP 版，挂载完成后立即删除磁盘上的 `kfh_mem.jsp`。
4. 按 `agent.md` 第三节逐项完成自检（确认 `X-Kfh-Relay` 命中、原后台 `getChatToken` 直通、`_kfh_ctrl` 与 `_kfh_history` 正常返回），并汇报验收结果。
```
