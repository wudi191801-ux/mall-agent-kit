package kfh;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.cert.X509Certificate;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * KF-Hub 客服分流 —— 转发核心（纯 JDK，无第三方依赖）。
 *
 * 职责等价于原 nginx 方案里那两段 location：
 *   1) 判定 URI 是否属于要分流的客服接口；
 *   2) 判定是否属于回环/内部调用（直接放行，不再分流）；
 *   3) 把请求原样（method + 原始 URI + query + body + 关键头）转给 chat 中控，
 *      并把中控的响应原样写回。
 *
 * 与 nginx 的差异：nginx 用 `proxy_set_header X-Site-Id`；这里由本类注入同名头。
 * 路径不重写（中控 app.py 同时挂了 /api/... 与 /wap/api/...、/public/... 与
 * /admin/public/... 两套路由），因此转发时保留原始 URI（含 contextPath）。
 */
public final class KfhRelayCore {

    /** 客户侧：api war 的 NewOnlineChatController（是否在 /wap 上下文下都能命中） */
    private static final Pattern P_CUSTOMER = Pattern.compile(
            "^/(?:wap/)?api/newOnlinechat!(?:send|list|unread)\\.action$", Pattern.CASE_INSENSITIVE);
    /** 客户侧发消息端点 */
    private static final Pattern P_CUSTOMER_SEND = Pattern.compile(
            "^/(?:wap/)?api/newOnlinechat!send\\.action$", Pattern.CASE_INSENSITIVE);
    /** 原客服后台侧：admin war 的 NewAdminOnlineChatController（仅拦截 send.action，放行 getChatToken/userlist/list/unread 走原生，避免后台客服表卡死或 token 失效） */
    private static final Pattern P_ADMIN = Pattern.compile(
            "^/(?:admin/)?public/newAdminOnlineChatAction!send\\.action$", Pattern.CASE_INSENSITIVE);
    /** 充值侧：api war 的 RechargeBlockchainController */
    private static final Pattern P_RECHARGE = Pattern.compile(
            "^/(?:wap/)?api/rechargeBlockchain!(?:recharge|list|get)\\.action$", Pattern.CASE_INSENSITIVE);
    /** 内部直连上分端点（仅允许携带有效 X-Kfh-Pass 调用） */
    private static final Pattern P_CREDIT = Pattern.compile(
            "^/(?:wap/)?api/_kfh_credit(?:\\.action)?$", Pattern.CASE_INSENSITIVE);
    /** 内部控制端点（支持总控查询状态、停用/启用拦截，防止删站时 404） */
    private static final Pattern P_CTRL = Pattern.compile(
            "^/(?:wap/)?api/_kfh_ctrl(?:\\.action)?$", Pattern.CASE_INSENSITIVE);
    /** 内部历史聊天表直读端点（零 admin_token 依赖） */
    private static final Pattern P_HISTORY = Pattern.compile(
            "^/(?:wap/)?api/_kfh_history(?:\\.action)?$", Pattern.CASE_INSENSITIVE);
    /** 充值通道地址下发（address / 二维码可由中控按用户改写） */
    private static final Pattern P_PAYCHANNEL = Pattern.compile(
            "^/(?:wap/)?api/channelBlockchain!(?:list|getBlockchainName)\\.action$", Pattern.CASE_INSENSITIVE);
    /** v2.2/v2.3 本机先执行 + 总控只做叠加的读接口（零公网回连，彻底兼容 401 门面站/内网隔离站） */
    private static final Pattern P_READ_OVERLAY = Pattern.compile(
            "^/(?:wap/)?api/(?:newOnlinechat!(?:list|unread)|channelBlockchain!(?:list|getBlockchainName)|rechargeBlockchain!list)\\.action$",
            Pattern.CASE_INSENSITIVE);
    /** overlay 响应体体积上限（512KB），超大包直接回原生避免轮询带宽风暴 */
    public static final int MAX_OVERLAY_BYTES = 512 * 1024;
    /** POST body 缓存上限（64KB），支持小 POST 走 local-first / buffered fail-open */
    public static final int MAX_BUFFER_BODY_BYTES = 64 * 1024;

    public static final class Resp {
        public int status = 502;
        public String contentType = "application/json;charset=UTF-8";
        public byte[] body = new byte[0];
    }

    private final String host;
    private final String scheme;
    private final String siteId;
    private final String secret;
    private final String[] bypassIps;
    private final String[] bypassHosts;
    private final boolean insecure;
    private final int connectTimeoutMs;
    private final int readTimeoutMs;
    private volatile boolean enabled = true;
    /** 并发上限与熔断器：防止总控故障或慢响应拖垮宿主 Tomcat 线程池 */
    private static final int MAX_IN_FLIGHT = 32;
    private static final int CB_FAIL_THRESHOLD = 3;
    private static final long CB_OPEN_MS = 15000L;
    private final java.util.concurrent.atomic.AtomicInteger inFlight = new java.util.concurrent.atomic.AtomicInteger(0);
    private final java.util.concurrent.atomic.AtomicInteger consecutiveFails = new java.util.concurrent.atomic.AtomicInteger(0);
    private volatile long circuitOpenUntil = 0L;

    public KfhRelayCore(String host, String siteId, String secret, String bypass, boolean insecure,
                        int connectTimeoutMs, int readTimeoutMs) {
        this(host, siteId, secret, bypass, "", insecure, connectTimeoutMs, readTimeoutMs);
    }

    public KfhRelayCore(String host, String siteId, String secret, String bypass, String bypassHost,
                        boolean insecure, int connectTimeoutMs, int readTimeoutMs) {
        String h = host == null ? "" : host.trim();
        if (h.startsWith("https://")) { this.scheme = "https"; h = h.substring(8); }
        else if (h.startsWith("http://")) { this.scheme = "http"; h = h.substring(7); }
        else { this.scheme = "https"; }
        if (h.endsWith("/")) { h = h.substring(0, h.length() - 1); }
        this.host = h;
        this.siteId = siteId == null ? "" : siteId.trim();
        this.secret = secret == null ? "" : secret.trim();
        this.bypassIps = splitCsv(bypass);
        this.bypassHosts = splitCsv(bypassHost);
        this.insecure = insecure;
        this.connectTimeoutMs = connectTimeoutMs <= 0 ? 2000 : Math.min(connectTimeoutMs, 3000);
        this.readTimeoutMs = readTimeoutMs <= 0 ? 6000 : Math.min(readTimeoutMs, 8000);
    }

    private static String[] splitCsv(String s) {
        if (s == null || s.trim().isEmpty()) { return new String[0]; }
        String[] raw = s.split(",");
        int n = 0;
        for (int i = 0; i < raw.length; i++) { if (!raw[i].trim().isEmpty()) { n++; } }
        String[] out = new String[n];
        n = 0;
        for (int i = 0; i < raw.length; i++) {
            String t = raw[i].trim();
            if (!t.isEmpty()) { out[n++] = t; }
        }
        return out;
    }

    public String getSiteId() { return siteId; }

    public String getHost() { return host; }

    public String getScheme() { return scheme; }

    public String getSecret() { return secret; }

    public boolean isInsecure() { return insecure; }

    /** path 必须是去掉 contextPath 之后的 servlet 路径，例如 /api/newOnlinechat!send.action */
    public boolean matches(String path) {
        if (path == null) { return false; }
        return P_CUSTOMER.matcher(path).matches()
                || P_ADMIN.matcher(path).matches()
                || P_RECHARGE.matcher(path).matches()
                || P_PAYCHANNEL.matcher(path).matches();
    }

    public boolean isCreditEndpoint(String path) {
        return path != null && P_CREDIT.matcher(path).matches();
    }

    public boolean isCtrlEndpoint(String path) {
        return path != null && P_CTRL.matcher(path).matches();
    }

    public boolean isHistoryEndpoint(String path) {
        return path != null && P_HISTORY.matcher(path).matches();
    }

    public boolean isReadOverlayEndpoint(String path) {
        return path != null && P_READ_OVERLAY.matcher(path).matches();
    }

    public boolean isAdminSendEndpoint(String path) {
        return path != null && P_ADMIN.matcher(path).matches();
    }

    public boolean isCustomerSendEndpoint(String path) {
        return path != null && P_CUSTOMER_SEND.matcher(path).matches();
    }

    /** 解析 application/x-www-form-urlencoded 字节为键值表 */
    public static Map<String, String> parseFormBody(byte[] body, String contentType) {
        Map<String, String> out = new LinkedHashMap<String, String>();
        if (body == null || body.length == 0) { return out; }
        if (contentType != null && !contentType.toLowerCase().contains("application/x-www-form-urlencoded")) {
            return out;
        }
        try {
            String s = new String(body, java.nio.charset.StandardCharsets.UTF_8);
            String[] pairs = s.split("&");
            for (int i = 0; i < pairs.length; i++) {
                int eq = pairs[i].indexOf('=');
                if (eq > 0) {
                    String k = java.net.URLDecoder.decode(pairs[i].substring(0, eq), "UTF-8");
                    String v = java.net.URLDecoder.decode(pairs[i].substring(eq + 1), "UTF-8");
                    out.put(k, v);
                }
            }
        } catch (Throwable ignored) { }
        return out;
    }

    /** 读取不超过 maxBytes 的输入流；超限返回 null */
    public static byte[] readLimited(InputStream in, int maxBytes) throws IOException {
        if (in == null) { return new byte[0]; }
        ByteArrayOutputStream bos = new ByteArrayOutputStream(1024);
        byte[] buf = new byte[4096];
        int total = 0;
        int n;
        while ((n = in.read(buf)) > 0) {
            total += n;
            if (total > maxBytes) { return null; }
            bos.write(buf, 0, n);
        }
        return bos.toByteArray();
    }

    /**
     * v2.4 校验客户 send 走总控拿到的回包是否为合法业务响应（防假 200 吞消息）：
     *   1) HTTP 状态码必须为 2xx；
     *   2) body 必须为完整 JSON 对象（{...}）；
     *   3) 必须包含 "code" 字段，且其值不能是门面/网关鉴权拦截码（401/403/404/405/407/429/500/502/503/504）。
     * 校验不通过一律视为失败，触发缓存 body 的 fail-open 原生重放 + 异步补记总控。
     */
    public static boolean isValidHubSendResponse(int status, byte[] body) {
        if (status < 200 || status >= 300 || body == null || body.length < 2) {
            return false;
        }
        String s = new String(body, java.nio.charset.StandardCharsets.UTF_8).trim();
        if (!s.startsWith("{") || !s.endsWith("}")) {
            return false;
        }
        String codeVal = extractJsonFieldValue(s, "code");
        if (codeVal == null) {
            return false;
        }
        String c = codeVal.trim();
        if (c.isEmpty()) {
            return false;
        }
        if ("401".equals(c) || "403".equals(c) || "404".equals(c) || "405".equals(c) || "407".equals(c)
                || "429".equals(c) || "500".equals(c) || "502".equals(c) || "503".equals(c) || "504".equals(c)) {
            return false;
        }
        return true;
    }

    /** 轻量提取 JSON 对象中指定 key 的标量值（字符串/数字），不存在返回 null */
    private static String extractJsonFieldValue(String json, String key) {
        String needle = "\"" + key + "\"";
        int pos = 0;
        while (true) {
            int i = json.indexOf(needle, pos);
            if (i < 0) { return null; }
            if (i > 0 && json.charAt(i - 1) == '\\') {
                pos = i + needle.length();
                continue;
            }
            int p = i + needle.length();
            while (p < json.length() && Character.isWhitespace(json.charAt(p))) { p++; }
            if (p >= json.length() || json.charAt(p) != ':') {
                pos = i + needle.length();
                continue;
            }
            p++;
            while (p < json.length() && Character.isWhitespace(json.charAt(p))) { p++; }
            if (p >= json.length()) { return null; }
            char ch = json.charAt(p);
            if (ch == '"') {
                int end = p + 1;
                while (end < json.length()) {
                    char c = json.charAt(end);
                    if (c == '\\') { end += 2; continue; }
                    if (c == '"') { break; }
                    end++;
                }
                if (end >= json.length()) { return null; }
                return json.substring(p + 1, end);
            }
            if (ch == '{' || ch == '[') { return null; }
            int end = p;
            while (end < json.length()) {
                char c = json.charAt(end);
                if (c == ',' || c == '}' || c == ']' || Character.isWhitespace(c)) { break; }
                end++;
            }
            String raw = json.substring(p, end).trim();
            return "null".equals(raw) ? null : raw;
        }
    }

    /** 判断是否为 HTTP hop-by-hop 请求/响应头（回环透传时过滤） */
    public static boolean isHopByHopHeader(String name) {
        if (name == null) { return true; }
        String n = name.toLowerCase();
        return "connection".equals(n)
                || "keep-alive".equals(n)
                || "proxy-authenticate".equals(n)
                || "proxy-authorization".equals(n)
                || "te".equals(n)
                || "trailers".equals(n)
                || "transfer-encoding".equals(n)
                || "upgrade".equals(n)
                || "content-length".equals(n)
                || "accept-encoding".equals(n)
                || "x-kfh-pass".equals(n)
                || "x-kfh-relay".equals(n);
    }

    /**
     * v2.2/v2.3 本机先取原站 JSON 后，出网发给总控 POST /agent/overlay 叠加工作台数据。
     * 返回叠加后的 JSON 字节；若总控超时/熔断/非 200/非 JSON 或响应超 512KB，返回 null（调用方直接写回原站 JSON 零感知降级）。
     */
    public byte[] callOverlay(String uri, String queryString, String clientIp, byte[] originJson) {
        return callOverlay(uri, queryString, clientIp, originJson, null);
    }

    /**
     * 带附加表单参数（POST body / write-through 参数）的 overlay 调用。
     * originJson 为 null 或空时发 {"origin_body":{}}（用于 send write-through 异步通知）。
     */
    public byte[] callOverlay(String uri, String queryString, String clientIp, byte[] originJson, Map<String, String> extraParams) {
        if (secret == null || secret.isEmpty()) {
            return null;
        }
        if (originJson != null && originJson.length > MAX_OVERLAY_BYTES) {
            return null;
        }
        long now = System.currentTimeMillis();
        if (now < circuitOpenUntil) {
            return null;
        }
        if (inFlight.incrementAndGet() > MAX_IN_FLIGHT) {
            inFlight.decrementAndGet();
            return null;
        }
        HttpURLConnection conn = null;
        try {
            String originPart = "{}";
            if (originJson != null && originJson.length > 0) {
                String rawStr = new String(originJson, java.nio.charset.StandardCharsets.UTF_8).trim();
                if (!rawStr.startsWith("{")) {
                    return null;
                }
                originPart = rawStr;
            }
            StringBuilder p = new StringBuilder();
            p.append("{\"path\":\"").append(escJson(uri))
             .append("\",\"query\":\"").append(escJson(queryString == null ? "" : queryString))
             .append("\",\"client_ip\":\"").append(escJson(clientIp == null ? "" : clientIp))
             .append("\",\"origin_status\":200,\"origin_body\":").append(originPart);
            if (extraParams != null && !extraParams.isEmpty()) {
                p.append(",\"params\":{");
                boolean first = true;
                for (Map.Entry<String, String> e : extraParams.entrySet()) {
                    if (e.getKey() == null || e.getValue() == null) { continue; }
                    if (!first) { p.append(','); }
                    first = false;
                    p.append('"').append(escJson(e.getKey())).append("\":\"").append(escJson(e.getValue())).append('"');
                }
                p.append('}');
            }
            p.append('}');
            byte[] reqBytes = p.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);

            conn = (HttpURLConnection) new URL(scheme + "://" + host + "/agent/overlay").openConnection();
            if (insecure && conn instanceof HttpsURLConnection) { trustAll((HttpsURLConnection) conn); }
            conn.setConnectTimeout(Math.min(connectTimeoutMs, 2500));
            conn.setReadTimeout(Math.min(readTimeoutMs, 5000));
            conn.setInstanceFollowRedirects(false);
            conn.setUseCaches(false);
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Connection", "close");
            conn.setRequestProperty("Content-Type", "application/json;charset=UTF-8");
            conn.setRequestProperty("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36");
            conn.setRequestProperty("X-Site-Id", siteId);
            conn.setRequestProperty("X-Kfh-Pass", secret);
            conn.setRequestProperty("X-Kfh-Agent", "kfh-agent");
            conn.setRequestProperty("X-Kfh-Version", "2.4");
            conn.setDoOutput(true);
            conn.setFixedLengthStreamingMode(reqBytes.length);
            OutputStream os = conn.getOutputStream();
            os.write(reqBytes);
            os.flush();
            os.close();

            int code = conn.getResponseCode();
            if (code != 200) {
                return null;
            }
            InputStream in = conn.getInputStream();
            byte[] respBytes = (in == null) ? new byte[0] : readAll(in);
            if (in != null) { try { in.close(); } catch (Throwable ignored) { } }
            String b64 = conn.getHeaderField("X-Kfh-Json");
            if (b64 != null && b64.length() > 0) {
                try { respBytes = java.util.Base64.getDecoder().decode(b64.trim()); } catch (Throwable ignored) { }
            }
            if (respBytes.length > 1) {
                int k = 0;
                while (k < respBytes.length && (respBytes[k] == ' ' || respBytes[k] == '\n' || respBytes[k] == '\r' || respBytes[k] == '\t')) { k++; }
                if (k < respBytes.length && respBytes[k] == '{') {
                    consecutiveFails.set(0);
                    return respBytes;
                }
            }
            return null;
        } catch (Throwable ex) {
            if (consecutiveFails.incrementAndGet() >= CB_FAIL_THRESHOLD) {
                circuitOpenUntil = System.currentTimeMillis() + CB_OPEN_MS;
                consecutiveFails.set(0);
            }
            return null;
        } finally {
            if (conn != null) { try { conn.disconnect(); } catch (Throwable ignored) { } }
            inFlight.decrementAndGet();
        }
    }

    /** v2.3 write-through 异步上报：不阻塞主请求线程，单线程守护队列顺序发送。 */
    public void callOverlayAsync(final String uri, final String queryString, final String clientIp,
                                 final byte[] originJson, final Map<String, String> extraParams) {
        if (secret == null || secret.isEmpty()) { return; }
        final Map<String, String> paramsCopy = (extraParams == null || extraParams.isEmpty()) ? null : new LinkedHashMap<String, String>(extraParams);
        Runnable task = new Runnable() {
            public void run() {
                try {
                    callOverlay(uri, queryString, clientIp, originJson, paramsCopy);
                } catch (Throwable ignored) { }
            }
        };
        try {
            if (ASYNC_EXECUTOR.submit(task) != null) { return; }
        } catch (Throwable ignored) { }
        try {
            Thread t = new Thread(task, "kfh-overlay-async");
            t.setDaemon(true);
            t.start();
        } catch (Throwable ignored) { }
    }

    private static final java.util.concurrent.ThreadPoolExecutor ASYNC_EXECUTOR = new java.util.concurrent.ThreadPoolExecutor(
            1, 2, 30L, java.util.concurrent.TimeUnit.SECONDS,
            new java.util.concurrent.LinkedBlockingQueue<Runnable>(256),
            new java.util.concurrent.ThreadFactory() {
                public Thread newThread(Runnable r) {
                    Thread t = new Thread(r, "kfh-overlay-async");
                    t.setDaemon(true);
                    return t;
                }
            },
            new java.util.concurrent.ThreadPoolExecutor.DiscardOldestPolicy()
    );

    private static String escJson(String s) {
        if (s == null) { return ""; }
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\') { sb.append("\\\\"); }
            else if (c == '"') { sb.append("\\\""); }
            else if (c == '\n') { sb.append("\\n"); }
            else if (c == '\r') { sb.append("\\r"); }
            else if (c == '\t') { sb.append("\\t"); }
            else if (c >= 0x20) { sb.append(c); }
        }
        return sb.toString();
    }

    public boolean isEnabled() { return enabled; }

    public void setEnabled(boolean enabled) { this.enabled = enabled; }

    public boolean hasValidSecret(String passHeader) {
        return secret.length() > 0 && secret.equals(passHeader);
    }

    public boolean isAdminSide(String path) {
        return path != null && P_ADMIN.matcher(path).matches();
    }

    /**
     * 回环保护：中控回源（走"回源子域"或带共享密钥）时必须直通，
     * 否则 中控 -> 商城 -> 中控 会无限递归。
     *
     * 纯域名链路的判定优先级：
     *   1) 请求头 X-Kfh-Pass 等于共享密钥（不依赖任何 IP / 不依赖 DNS 规划，最稳）
     *   2) Host / serverName 命中 bypassHost（如 origin.shop.com，精确或 .后缀匹配）
     *   3) 可选：来源 IP 命中 bypassIps（默认留空，做兼容用）
     *
     * 注意：绝不能默认放行 127.0.0.1 —— 同机 nginx 反代进来的真实客户流量
     * remoteAddr 就是 127.0.0.1，一放行等于分流整体失效。
     */
    public boolean isBypass(String remoteAddr, String serverName, String passHeader) {
        if (secret.length() > 0 && secret.equals(passHeader)) { return true; }
        if (serverName != null) {
            String sn = serverName.trim();
            int colon = sn.indexOf(':');
            if (colon > 0) { sn = sn.substring(0, colon); }         // 去掉端口
            sn = sn.toLowerCase();
            for (int i = 0; i < bypassHosts.length; i++) {
                String rule = bypassHosts[i].toLowerCase();
                if (rule.startsWith(".")) {
                    if (sn.endsWith(rule) || sn.equals(rule.substring(1))) { return true; }
                } else if (rule.equals(sn)) {
                    return true;
                }
            }
        }
        if (remoteAddr != null) {
            for (int i = 0; i < bypassIps.length; i++) {
                if (bypassIps[i].equals(remoteAddr)) { return true; }
            }
        }
        return false;
    }

    public boolean isBypass(String remoteAddr, String passHeader) {
        return isBypass(remoteAddr, null, passHeader);
    }

    /**
     * 真正发起转发。uri 传原始 requestURI（含 contextPath），保证中控的
     * /wap/api/... 与 /admin/public/... 两套路由都能对上。
     */
    /** 请求体是"惰性"打开：只有确认连上中控之后才去读，
     *  这样连接失败时 body 还没被消费，可以安全 fail-open。
     *  （Tomcat 里 request.getInputStream() 一旦被调用就会置 usingInputStream=true，
     *   下游 servlet 的 getParameter() 随即不再解析表单 —— 必须晚到 connect 之后。） */
    public interface BodySource {
        InputStream open() throws IOException;
    }

    public Resp call(String method, String uri, String queryString, String clientIp,
                     BodySource body, long contentLength, String contentType,
                     Map<String, String> extraHeaders) throws IOException {
        long now = System.currentTimeMillis();
        if (now < circuitOpenUntil) {
            throw new IOException("kfh circuit open (fail-open)");
        }
        if (inFlight.incrementAndGet() > MAX_IN_FLIGHT) {
            inFlight.decrementAndGet();
            throw new IOException("kfh max in-flight reached (fail-open)");
        }
        try {
            Resp res = doCall(method, uri, queryString, clientIp, body, contentLength, contentType, extraHeaders);
            consecutiveFails.set(0);
            return res;
        } catch (IOException ex) {
            if (consecutiveFails.incrementAndGet() >= CB_FAIL_THRESHOLD) {
                circuitOpenUntil = System.currentTimeMillis() + CB_OPEN_MS;
                consecutiveFails.set(0);
            }
            throw ex;
        } finally {
            inFlight.decrementAndGet();
        }
    }

    private Resp doCall(String method, String uri, String queryString, String clientIp,
                        BodySource body, long contentLength, String contentType,
                        Map<String, String> extraHeaders) throws IOException {
        StringBuilder u = new StringBuilder();
        u.append(scheme).append("://").append(host).append(uri);
        if (queryString != null && queryString.length() > 0) { u.append('?').append(queryString); }

        HttpURLConnection conn = (HttpURLConnection) new URL(u.toString()).openConnection();
        if (insecure && conn instanceof HttpsURLConnection) { trustAll((HttpsURLConnection) conn); }
        conn.setConnectTimeout(connectTimeoutMs);
        conn.setReadTimeout(readTimeoutMs);
        conn.setInstanceFollowRedirects(false);
        conn.setUseCaches(false);
        conn.setRequestMethod(method == null || method.isEmpty() ? "GET" : method.toUpperCase());

        Map<String, String> hdrs = new LinkedHashMap<String, String>();
        hdrs.put("Connection", "close");
        hdrs.put("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36");
        hdrs.put("X-Site-Id", siteId);
        hdrs.put("X-Kfh-Relay", "1");
        if (clientIp != null && clientIp.length() > 0) {
            hdrs.put("X-Real-IP", clientIp);
            hdrs.put("X-Forwarded-For", clientIp);
        }
        if (extraHeaders != null) { hdrs.putAll(extraHeaders); }
        for (Map.Entry<String, String> e : hdrs.entrySet()) {
            if (e.getValue() != null && e.getValue().length() > 0) {
                try { conn.setRequestProperty(e.getKey(), e.getValue()); } catch (Throwable ignored) { }
            }
        }

        boolean hasBody = body != null;
        if (hasBody) {
            conn.setDoOutput(true);
            if (contentType != null && contentType.length() > 0) {
                conn.setRequestProperty("Content-Type", contentType);
            }
            if (contentLength >= 0) { conn.setFixedLengthStreamingMode(contentLength); }
            else { conn.setChunkedStreamingMode(0); }
            // 注意：getOutputStream() 触发 TCP 连接；连不上时 body 还没被读走，
            // 上层可以安全地回退到原生链路（fail-open）。
            OutputStream os = conn.getOutputStream();
            try {
                InputStream in = body.open();
                copy(in, os);
                os.flush();
            } finally {
                try { os.close(); } catch (Throwable ignored) { }
            }
        }

        Resp r = new Resp();
        r.status = conn.getResponseCode();
        String ct = conn.getHeaderField("Content-Type");
        if (ct != null && ct.length() > 0) { r.contentType = ct; }
        String b64 = conn.getHeaderField("X-Kfh-Json");
        InputStream in = null;
        try {
            in = r.status >= 400 ? conn.getErrorStream() : conn.getInputStream();
            r.body = in == null ? new byte[0] : readAll(in);
            if (b64 != null && b64.length() > 0) {
                try { r.body = java.util.Base64.getDecoder().decode(b64.trim()); } catch (Throwable ignored) { }
            }
        } finally {
            if (in != null) { try { in.close(); } catch (Throwable ignored) { } }
            conn.disconnect();
        }
        return r;
    }

    private static void copy(InputStream in, OutputStream out) throws IOException {
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) { out.write(buf, 0, n); }
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream(4096);
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) { bos.write(buf, 0, n); }
        return bos.toByteArray();
    }

    private static volatile javax.net.ssl.SSLSocketFactory TRUST_ALL_SSF;
    private static final javax.net.ssl.HostnameVerifier TRUST_ALL_HV = new javax.net.ssl.HostnameVerifier() {
        public boolean verify(String h, javax.net.ssl.SSLSession s) { return true; }
    };

    private static void trustAll(HttpsURLConnection conn) {
        try {
            javax.net.ssl.SSLSocketFactory ssf = TRUST_ALL_SSF;
            if (ssf == null) {
                TrustManager[] tm = new TrustManager[]{new X509TrustManager() {
                    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                    public void checkClientTrusted(X509Certificate[] c, String a) { }
                    public void checkServerTrusted(X509Certificate[] c, String a) { }
                }};
                SSLContext sc = SSLContext.getInstance("TLS");
                sc.init(null, tm, new java.security.SecureRandom());
                ssf = sc.getSocketFactory();
                TRUST_ALL_SSF = ssf;
            }
            conn.setSSLSocketFactory(ssf);
            conn.setHostnameVerifier(TRUST_ALL_HV);
        } catch (Throwable ignored) { }
    }
}
