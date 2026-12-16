# Mall Agent Kit (`v2.3`)

面向 **USDT 商城（Tomcat 7 / 8 / 8.5 / 9 · JDK 8+ · `javax.servlet`）** 的轻量化接入组件包，包含 **JAR 热挂载版** 与 **JSP 内存装配版** 的预编译成品、完整 Java 源码、编译期依赖与一键编译脚本。

> 本仓库仅包含被控端接入组件与文档，**不包含任何总控端代码、真实服务器地址或密钥**。详细接入步骤与二次改造说明请阅读 [agent.md](./agent.md)。

---

## 目录结构

```text
mall-agent-kit/
├── README.md                 # 本说明文档
├── CHANGELOG.md              # 版本更新日志
├── agent.md                  # 面向 AI Agent 的完整接入、验收与二次改造指南
├── build/
│   └── kfh-agent.jar         # 预编译成品 JAR（JDK 8 字节码）
├── kfh_mem.jsp               # 单文件 JSP 内存装配版（挂载后删除磁盘文件）
├── src/kfh/                  # JAR 版完整 Java 源码（8 个文件）
│   ├── KfhAgent.java         # 入口：动态 Attach / -javaagent 启动挂载 / 热卸载 / 同步自检
│   ├── KfhEnroll.java        # /agent/register 自动握手注册
│   ├── KfhValve.java         # Tomcat Context Pipeline Valve 适配器
│   ├── KfhRelayFilter.java   # Servlet Filter 适配器
│   ├── KfhRelayCore.java     # 路由匹配、并发上限、熔断器、防回环与防压缩解码
│   ├── KfhHistoryHandler.java# Spring DataSource 直读聊天/充值表（动态适配列）
│   ├── KfhCreditHandler.java # 内存反射直连钱包上分
│   └── KfhPushWorker.java    # 首次挂载全量分批推送 + 15s 反向心跳与任务轮询
├── _libs/                    # 编译期 Tomcat / Servlet 依赖 JAR
├── build.sh                  # Linux / macOS 一键编译脚本
└── build.ps1                 # Windows PowerShell 一键编译脚本
```

---

## 快速接入（二选一，不可同进程同时挂载）

> 将 `<HUB_ORIGIN>`、`<ENROLL_KEY>`、`<TARGET_API_URL>`、`<TARGET_ADMIN_URL>`、`<SITE_ID>`、`<SITE_NAME>` 替换为实际参数。

### 方式 A：JAR 热挂载（推荐，兼容 JDK 8 / 11 / 17 / 21 & Tomcat 7 / 8 / 8.5 / 9）

```bash
PID=$(pgrep -f '[o]rg.apache.catalina.startup.Bootstrap' | head -n 1)
TOOLS=$(find /usr/lib/jvm /usr/java /opt -name tools.jar 2>/dev/null | head -n 1)

# JDK 8（需要 tools.jar）
java -cp "$TOOLS:./build/kfh-agent.jar" kfh.KfhAgent "$PID" \
  "hub=<HUB_ORIGIN>;insecure=1;key=<ENROLL_KEY>;api=<TARGET_API_URL>;admin=<TARGET_ADMIN_URL>;site=<SITE_ID>;name=<SITE_NAME>"

# JDK 11 / 17+（内置 jdk.attach，无需 tools.jar）
java -jar ./build/kfh-agent.jar "$PID" \
  "hub=<HUB_ORIGIN>;insecure=1;key=<ENROLL_KEY>;api=<TARGET_API_URL>;admin=<TARGET_ADMIN_URL>;site=<SITE_ID>;name=<SITE_NAME>"
```

- **热卸载**：`java -cp "$TOOLS:./build/kfh-agent.jar" kfh.KfhAgent "$PID" "act=del"`
- **注意**：清理临时文件时**严禁删除 `/tmp/.java_pid<PID>`**，否则当前进程在不重启前无法二次 Attach。

### 方式 B：JSP 内存装配（不落盘 JAR，适合 Attach 不可用场景）

```bash
# 1. 上传 kfh_mem.jsp 到目标机 /wap 对应目录并触发挂载（若曾挂载旧 JAR 版会自动摘除旧 Valve）
curl -s -m 15 "http://127.0.0.1:<TOMCAT_PORT>/wap/kfh_mem.jsp?hub=<HUB_ORIGIN>&key=<ENROLL_KEY>&api=<TARGET_API_URL>&admin=<TARGET_ADMIN_URL>&site=<SITE_ID>&name=<SITE_NAME>&insecure=1"

# 2. 挂载成功后立即删除磁盘上的 kfh_mem.jsp（Filter 已常驻内存）
rm -f <WEBAPP_API_DIR>/kfh_mem.jsp
```

---

## 验收标准

1. 安装输出包含 **`VERIFY_RESULT=PASS`**（含 `ENROLL_OK`、`REVERSE_HEARTBEAT=OK (HTTP 204)`，JSP 版还含 `MOUNT=OK` 与 `DATASOURCE=OK`）。
2. 本机验证流量分流命中与后台直通：
   ```bash
   # 预期：HTTP 200，响应头带 X-Kfh-Relay: overlay:<SITE_ID>（或 hit:<SITE_ID>）
   curl -i -s -m 8 "http://127.0.0.1:<TOMCAT_PORT>/wap/api/newOnlinechat!unread.action"

   # 预期：直通原生 Tomcat（不含 X-Kfh-Relay）
   curl -i -s -m 5 "http://127.0.0.1:<TOMCAT_PORT>/admin/public/newAdminOnlineChatAction!getChatToken.action"
   ```

---

## 二次修改与重新编译

如需针对不同商城分支调整路由、表字段或上分方法，请先查阅 [agent.md](./agent.md) 第四节，修改源码后执行：

```bash
# Linux / macOS（自动使用自带 _libs，也可传参指定目标机 tomcat/lib）
bash build.sh

# Windows PowerShell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```
