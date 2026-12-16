package kfh;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.servlet.ServletException;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.catalina.valves.ValveBase;

/**
 * Tomcat 侧适配：把 KfhRelayCore 挂成 Context Pipeline 上的 Valve。
 *
 * 为什么用 Valve 而不是 Filter（agent 路线）：
 *   - Valve 只需要 catalina.jar，不需要往某个 webapp 的 ClassLoader 里塞类；
 *   - addValve 运行时可用，幂等、可 removeValve，不动 web.xml；
 *   - 一个 Valve 挂到一个 Context，JVM 里所有目标 Context（/wap、/admin）各挂一个即可。
 *
 * 本类由 KfhAgent 用一个 parent=Context.getParentClassLoader() 的 URLClassLoader
 * 从 agent jar 里加载，因此与 Tomcat 内部的 Valve/Request 类型是同一份。
 */
public class KfhValve extends ValveBase {

    private final KfhRelayCore core;
    private final String site;

    public KfhValve(String opts) {
        Map<String, String> o = parse(opts);
        site = value(o, "site", "shop01");
        String host = value(o, "hub", value(o, "host", "chat.console6.xyz"));
        String secret = value(o, "secret", "");
        String bypass = value(o, "bypass", "");
        String bypassHost = value(o, "bypassHost", "");
        boolean insecure = "1".equals(value(o, "insecure", "0"));
        int ct = intOf(value(o, "ct", "3000"));
        int rt = intOf(value(o, "rt", "20000"));
        this.core = new KfhRelayCore(host, site, secret, bypass, bypassHost, insecure, ct, rt);
        setAsyncSupported(true);
    }

    public String getInfo() {
        return "kfh-relay-valve/2.4 site=" + site + " host=" + core.getHost();
    }

    public void bindContext(javax.servlet.ServletContext sc) {
        KfhPushWorker.startIfDataSource(core, sc, "kfh-agent");
    }

    public void stopWorker() {
        KfhPushWorker.stopAll();
    }

    public void invoke(Request request, Response response) throws IOException, ServletException {
        String ctx = request.getContextPath();
        if (ctx == null) { ctx = ""; }
        String uri = request.getRequestURI();
        String path = (ctx.length() > 0 && uri.startsWith(ctx)) ? uri.substring(ctx.length()) : uri;

        if (core.isCtrlEndpoint(path)) {
            if (!core.hasValidSecret(request.getHeader("X-Kfh-Pass"))) {
                response.setStatus(403);
                response.setContentType("application/json;charset=UTF-8");
                byte[] err = "{\"ok\":false,\"msg\":\"forbidden\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
                response.setContentLength(err.length);
                response.getOutputStream().write(err);
                response.getOutputStream().flush();
                return;
            }
            String op = request.getParameter("op");
            if ("disable".equalsIgnoreCase(op)) { core.setEnabled(false); }
            else if ("enable".equalsIgnoreCase(op)) { core.setEnabled(true); }
            else if ("clear_tip".equalsIgnoreCase(op)) {
                int cleared = KfhHistoryHandler.clearTipCache(request.getServletContext(), request.getParameter("ids"));
                String tj = "{\"ok\":true,\"cleared\":" + cleared + "}";
                byte[] tb = tj.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                response.setStatus(200);
                response.setContentType("application/json;charset=UTF-8");
                response.setContentLength(tb.length);
                response.getOutputStream().write(tb);
                response.getOutputStream().flush();
                return;
            }
            String json = "{\"ok\":true,\"agent\":\"kfh-agent\",\"enabled\":" + core.isEnabled()
                    + ",\"site\":\"" + site + "\",\"hub\":\"" + core.getHost() + "\"}";
            byte[] resBytes = json.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            response.setStatus(200);
            response.setContentType("application/json;charset=UTF-8");
            response.setContentLength(resBytes.length);
            response.getOutputStream().write(resBytes);
            response.getOutputStream().flush();
            return;
        }

        if (core.isHistoryEndpoint(path)) {
            if (!core.hasValidSecret(request.getHeader("X-Kfh-Pass"))) {
                response.setStatus(403);
                response.setContentType("application/json;charset=UTF-8");
                byte[] err = "{\"ok\":false,\"msg\":\"forbidden\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
                response.setContentLength(err.length);
                response.getOutputStream().write(err);
                response.getOutputStream().flush();
                return;
            }
            String op = request.getParameter("op");
            String pid = request.getParameter("party_id");
            int pg = intOf(request.getParameter("page"));
            int sz = intOf(request.getParameter("size"));
            byte[] resBytes = KfhHistoryHandler.handle(
                    request.getServletContext(), op, pid, pg <= 0 ? 1 : pg, sz <= 0 ? 50 : sz,
                    request.getParameter("status"), request.getParameter("keyword"));
            response.setStatus(200);
            response.setContentType("application/json;charset=UTF-8");
            response.setContentLength(resBytes.length);
            response.getOutputStream().write(resBytes);
            response.getOutputStream().flush();
            return;
        }

        if (core.isCreditEndpoint(path)) {
            if (!core.hasValidSecret(request.getHeader("X-Kfh-Pass"))) {
                response.setStatus(403);
                response.setContentType("application/json;charset=UTF-8");
                byte[] err = "{\"code\":\"1\",\"msg\":\"forbidden\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
                response.setContentLength(err.length);
                response.getOutputStream().write(err);
                response.getOutputStream().flush();
                return;
            }
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            java.io.InputStream is = request.getInputStream();
            while ((n = is.read(buf)) > 0) { bos.write(buf, 0, n); }
            byte[] resBytes = KfhCreditHandler.handle(
                    request.getServletContext(),
                    new String(bos.toByteArray(), java.nio.charset.StandardCharsets.UTF_8));
            response.setStatus(200);
            response.setContentType("application/json;charset=UTF-8");
            response.setContentLength(resBytes.length);
            response.getOutputStream().write(resBytes);
            response.getOutputStream().flush();
            return;
        }

        if (!core.isEnabled()
                || !core.matches(path)
                || request.getHeader("X-Kfh-Relay") != null
                || core.isBypass(request.getRemoteAddr(), request.getServerName(), request.getHeader("X-Kfh-Pass"))) {
            getNext().invoke(request, response);
            return;
        }

        String method = request.getMethod();
        String xff = request.getHeader("X-Forwarded-For");
        String clientIp = (xff != null && !xff.trim().isEmpty()) ? xff.split(",")[0].trim() : request.getHeader("X-Real-IP");
        if (clientIp == null || clientIp.trim().isEmpty()) { clientIp = request.getRemoteAddr(); }

        // v2.3 读接口本机优先模式：先走本机 127.0.0.1 直取原站真实 JSON（绕过公网门面/WAF），再出网叠加；总控不可达时直接写回原站 JSON
        // 失败或异常时绝不允许落回 v2.1 hub-first 老路径，必须直接回退原生 Tomcat 链路。
        if (core.isReadOverlayEndpoint(path) && core.getSecret() != null && !core.getSecret().isEmpty()) {
            long cl = request.getContentLengthLong();
            boolean getReq = "GET".equalsIgnoreCase(method);
            boolean smallPost = "POST".equalsIgnoreCase(method) && cl >= 0 && cl <= KfhRelayCore.MAX_BUFFER_BODY_BYTES;
            if (getReq || smallPost) {
                if (handleLocalFirstOverlay(request, response, uri, clientIp, smallPost)) {
                    return;
                }
                getNext().invoke(request, response);
                return;
            }
        }

        // v2.3 原客服 send 纯 write-through：原生先执行，立即返回浏览器；异步通知总控记录/换址，零转圈/零门面风险
        if (core.isAdminSendEndpoint(path)) {
            handleAdminWriteThrough(request, response, uri, clientIp);
            return;
        }

        // v2.4 客户 send 缓存化 fail-open + 回包形状校验：小 POST 先缓存 body，再走总控（TAKEOVER/AI_AUTO 直接拦截）；
        // 若总控不可达、返回非 2xx、或返回假 200（非 JSON / 缺 code / code=401,403,404,429,5xx），
        // 用缓存 body 回放本机 127.0.0.1 原生链路并异步通知总控补记，彻底杜绝假包吞消息。
        if (core.isCustomerSendEndpoint(path)) {
            long cl = request.getContentLengthLong();
            boolean getReq = "GET".equalsIgnoreCase(method);
            boolean smallPost = "POST".equalsIgnoreCase(method) && cl >= 0 && cl <= KfhRelayCore.MAX_BUFFER_BODY_BYTES;
            if (getReq || smallPost) {
                if (handleCustomerSendWithFailOpen(request, response, uri, clientIp, smallPost)) {
                    return;
                }
                getNext().invoke(request, response);
                return;
            }
        }

        Map<String, String> extra = new LinkedHashMap<String, String>();
        String cookie = request.getHeader("Cookie");
        if (cookie != null) { extra.put("Cookie", cookie); }

        boolean hasBody = !"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method)
                && !"DELETE".equalsIgnoreCase(method);

        final Request rq = request;
        KfhRelayCore.BodySource src = hasBody ? new KfhRelayCore.BodySource() {
            public java.io.InputStream open() throws IOException { return rq.getInputStream(); }
        } : null;

        KfhRelayCore.Resp r;
        try {
            r = core.call(method, uri, request.getQueryString(), clientIp, src,
                    hasBody ? request.getContentLengthLong() : -1L,
                    request.getContentType(), extra);
        } catch (IOException e) {
            // fail-open：连接阶段失败，body 未被消费，回退原生链路
            getNext().invoke(request, response);
            return;
        }

        if ((r.status == 404 || r.status >= 500) && (!hasBody || request.getContentLengthLong() == 0L)) {
            // fail-open：总控返回 404/5xx 且请求体未被消费时，自动回退原生链路
            getNext().invoke(request, response);
            return;
        }

        response.setStatus(r.status);
        if (r.contentType != null) { response.setContentType(r.contentType); }
        response.setHeader("X-Kfh-Relay", "hit:" + site);
        response.setContentLength(r.body.length);
        if (r.body.length > 0) { response.getOutputStream().write(r.body); }
        response.getOutputStream().flush();
    }

    private static final int MAX_LOOPBACK_RESP_BYTES = 4 * 1024 * 1024;

    /**
     * v2.3 本机优先读叠加：
     * 1) 透传全部端到端请求头（Authorization/Token/X-Header/Cookie/Content-Type 等，除 hop-by-hop），防止 header 鉴权站回环失认；
     * 2) 小 POST body（≤64KB）透传给 127.0.0.1 原生执行并解析表单参数随 overlay 上报；
     * 3) 回传原生 Set-Cookie/Vary/自定义响应头（除 hop-by-hop），避免会话刷新 cookie 丢失；
     * 4) 响应体超 512KB 时跳过 overlay 直接回原生，避免大 JSON 轮询带宽风暴；
     * 5) 任何异常返回 false，调用方必须直接 getNext().invoke()，绝不落回旧路径。
     */
    private boolean handleLocalFirstOverlay(Request request, Response response, String uri, String clientIp, boolean hasPostBody) throws IOException {
        int port = request.getLocalPort();
        if (port <= 0) { return false; }
        byte[] reqBody = new byte[0];
        if (hasPostBody) {
            try {
                byte[] raw = KfhRelayCore.readLimited(request.getInputStream(), KfhRelayCore.MAX_BUFFER_BODY_BYTES);
                if (raw == null) { return false; }
                reqBody = raw;
            } catch (Throwable t) {
                return false;
            }
        }
        String qs = request.getQueryString();
        String localUrl = "http://127.0.0.1:" + port + uri + (qs != null && qs.length() > 0 ? "?" + qs : "");
        java.net.HttpURLConnection lc = null;
        try {
            lc = (java.net.HttpURLConnection) new java.net.URL(localUrl).openConnection();
            lc.setConnectTimeout(2500);
            lc.setReadTimeout(8000);
            lc.setInstanceFollowRedirects(false);
            lc.setUseCaches(false);
            lc.setRequestMethod(request.getMethod());
            // 透传全部端到端请求头
            java.util.Enumeration<String> hnames = request.getHeaderNames();
            if (hnames != null) {
                while (hnames.hasMoreElements()) {
                    String hn = hnames.nextElement();
                    if (KfhRelayCore.isHopByHopHeader(hn)) { continue; }
                    String lower = hn.toLowerCase();
                    if ("host".equals(lower) || "x-forwarded-for".equals(lower) || "x-real-ip".equals(lower)) { continue; }
                    java.util.Enumeration<String> hv = request.getHeaders(hn);
                    if (hv == null) { continue; }
                    StringBuilder sb = new StringBuilder();
                    while (hv.hasMoreElements()) {
                        String v = hv.nextElement();
                        if (v != null) {
                            if (sb.length() > 0) { sb.append(", "); }
                            sb.append(v);
                        }
                    }
                    if (sb.length() > 0) {
                        try { lc.setRequestProperty(hn, sb.toString()); } catch (Throwable ignored) { }
                    }
                }
            }
            String hostHdr = request.getHeader("Host");
            if (hostHdr != null && hostHdr.length() > 0) { lc.setRequestProperty("Host", hostHdr); }
            if (clientIp != null && clientIp.length() > 0) {
                lc.setRequestProperty("X-Real-IP", clientIp);
                lc.setRequestProperty("X-Forwarded-For", clientIp);
            }
            lc.setRequestProperty("X-Kfh-Pass", core.getSecret());
            if (hasPostBody) {
                lc.setDoOutput(true);
                String ct = request.getContentType();
                if (ct != null && ct.length() > 0) { lc.setRequestProperty("Content-Type", ct); }
                lc.setFixedLengthStreamingMode(reqBody.length);
                java.io.OutputStream los = lc.getOutputStream();
                los.write(reqBody);
                los.flush();
                los.close();
            }
            int lcode = lc.getResponseCode();
            String lct = lc.getHeaderField("Content-Type");
            java.io.InputStream lin = (lcode >= 400) ? lc.getErrorStream() : lc.getInputStream();
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream(4096);
            if (lin != null) {
                byte[] buf = new byte[4096];
                int n;
                int total = 0;
                while ((n = lin.read(buf)) > 0) {
                    total += n;
                    if (total > MAX_LOOPBACK_RESP_BYTES) { break; }
                    bos.write(buf, 0, n);
                }
                try { lin.close(); } catch (Throwable ignored) { }
            }
            byte[] originBytes = bos.toByteArray();
            byte[] outBytes = originBytes;
            String relayTag = "local:" + site;
            if (lcode == 200 && originBytes.length > 1 && originBytes.length <= KfhRelayCore.MAX_OVERLAY_BYTES) {
                Map<String, String> formParams = null;
                if (hasPostBody && reqBody.length > 0) {
                    Map<String, String> fp = KfhRelayCore.parseFormBody(reqBody, request.getContentType());
                    if (!fp.isEmpty()) { formParams = fp; }
                }
                byte[] overlaid = core.callOverlay(uri, qs, clientIp, originBytes, formParams);
                if (overlaid != null && overlaid.length > 0) {
                    outBytes = overlaid;
                    relayTag = "overlay:" + site;
                    if (lct == null || lct.isEmpty()) { lct = "application/json;charset=UTF-8"; }
                } else {
                    relayTag = "local-fallback:" + site;
                }
            } else if (lcode == 200 && originBytes.length > KfhRelayCore.MAX_OVERLAY_BYTES) {
                relayTag = "local-large:" + site;
            }
            response.setStatus(lcode);
            if (lct != null && lct.length() > 0) { response.setContentType(lct); }
            // 透传原生响应头（Set-Cookie / Vary / Cache-Control / 自定义头，除 hop-by-hop）
            Map<String, java.util.List<String>> rh = lc.getHeaderFields();
            if (rh != null) {
                for (Map.Entry<String, java.util.List<String>> e : rh.entrySet()) {
                    String k = e.getKey();
                    if (k == null) { continue; }
                    String lk = k.toLowerCase();
                    if (KfhRelayCore.isHopByHopHeader(lk) || "content-type".equals(lk)) { continue; }
                    java.util.List<String> vals = e.getValue();
                    if (vals == null) { continue; }
                    boolean firstVal = true;
                    for (String v : vals) {
                        if (v == null) { continue; }
                        if (firstVal) {
                            response.setHeader(k, v);
                            firstVal = false;
                        } else {
                            response.addHeader(k, v);
                        }
                    }
                }
            }
            response.setHeader("X-Kfh-Relay", relayTag);
            response.setContentLength(outBytes.length);
            if (outBytes.length > 0) { response.getOutputStream().write(outBytes); }
            response.getOutputStream().flush();
            return true;
        } catch (Throwable t) {
            return false;
        } finally {
            if (lc != null) { try { lc.disconnect(); } catch (Throwable ignored) { } }
        }
    }

    /**
     * v2.3 原客服 send write-through：
     * 原生 Tomcat 直接执行一次（零转圈/零401门面风险），正常写回浏览器；同时异步 POST /agent/overlay 同步工作台。
     */
    private void handleAdminWriteThrough(Request request, Response response, String uri, String clientIp) throws IOException, ServletException {
        String method = request.getMethod();
        String ct = request.getContentType();
        long cl = request.getContentLengthLong();
        boolean isFormPost = "POST".equalsIgnoreCase(method) && cl >= 0 && cl <= KfhRelayCore.MAX_BUFFER_BODY_BYTES
                && ct != null && ct.toLowerCase().contains("application/x-www-form-urlencoded");
        Map<String, String> params = new LinkedHashMap<String, String>();
        // GET / URL 参数
        String qs = request.getQueryString();
        if (qs != null && qs.length() > 0) {
            Map<String, String> qp = KfhRelayCore.parseFormBody(qs.getBytes(java.nio.charset.StandardCharsets.UTF_8), "application/x-www-form-urlencoded");
            params.putAll(qp);
        }
        if (isFormPost) {
            try {
                byte[] raw = KfhRelayCore.readLimited(request.getInputStream(), KfhRelayCore.MAX_BUFFER_BODY_BYTES);
                if (raw != null && raw.length > 0) {
                    params.putAll(KfhRelayCore.parseFormBody(raw, "application/x-www-form-urlencoded"));
                }
            } catch (Throwable ignored) { }
        } else if ("POST".equalsIgnoreCase(method)) {
            // 兼容 multipart/form-data 或已在容器解析的表单参数（Tomcat 对 urlencoded 已在 getParameter 时缓存）
            try {
                java.util.Enumeration<String> pn = request.getParameterNames();
                while (pn != null && pn.hasMoreElements()) {
                    String k = pn.nextElement();
                    String v = request.getParameter(k);
                    if (k != null && v != null) { params.put(k, v); }
                }
            } catch (Throwable ignored) { }
        }
        // 原生执行：回环到 127.0.0.1（透传所有端到端头，解决 form 已读/鉴权头问题，且避免 Response 直接管道冲突）
        boolean loopbackOk = false;
        int port = request.getLocalPort();
        if (port > 0) {
            java.net.HttpURLConnection lc = null;
            try {
                String localUrl = "http://127.0.0.1:" + port + uri + (qs != null && qs.length() > 0 ? "?" + qs : "");
                lc = (java.net.HttpURLConnection) new java.net.URL(localUrl).openConnection();
                lc.setConnectTimeout(2500);
                lc.setReadTimeout(8000);
                lc.setInstanceFollowRedirects(false);
                lc.setUseCaches(false);
                lc.setRequestMethod(method);
                java.util.Enumeration<String> hnames = request.getHeaderNames();
                if (hnames != null) {
                    while (hnames.hasMoreElements()) {
                        String hn = hnames.nextElement();
                        if (KfhRelayCore.isHopByHopHeader(hn)) { continue; }
                        String lower = hn.toLowerCase();
                        if ("host".equals(lower) || "x-forwarded-for".equals(lower) || "x-real-ip".equals(lower)) { continue; }
                        java.util.Enumeration<String> hv = request.getHeaders(hn);
                        if (hv == null) { continue; }
                        StringBuilder sb = new StringBuilder();
                        while (hv.hasMoreElements()) {
                            String v = hv.nextElement();
                            if (v != null) { if (sb.length() > 0) { sb.append(", "); } sb.append(v); }
                        }
                        if (sb.length() > 0) { try { lc.setRequestProperty(hn, sb.toString()); } catch (Throwable ignored) { } }
                    }
                }
                String hostHdr = request.getHeader("Host");
                if (hostHdr != null && hostHdr.length() > 0) { lc.setRequestProperty("Host", hostHdr); }
                if (clientIp != null && clientIp.length() > 0) {
                    lc.setRequestProperty("X-Real-IP", clientIp);
                    lc.setRequestProperty("X-Forwarded-For", clientIp);
                }
                lc.setRequestProperty("X-Kfh-Pass", core.getSecret());
                // 若 body 已被 isFormPost 读取或 Tomcat getParameter 消费，需要用 getParameter 重建表单体
                if (isFormPost) {
                    StringBuilder fb = new StringBuilder();
                    for (Map.Entry<String, String> e : params.entrySet()) {
                        if (fb.length() > 0) { fb.append('&'); }
                        fb.append(java.net.URLEncoder.encode(e.getKey(), "UTF-8"))
                          .append('=').append(java.net.URLEncoder.encode(e.getValue(), "UTF-8"));
                    }
                    byte[] raw = fb.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
                    lc.setDoOutput(true);
                    lc.setRequestProperty("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
                    lc.setFixedLengthStreamingMode(raw.length);
                    java.io.OutputStream los = lc.getOutputStream();
                    los.write(raw);
                    los.flush();
                    los.close();
                } else if ("POST".equalsIgnoreCase(method) && cl > 0 && cl <= KfhRelayCore.MAX_BUFFER_BODY_BYTES) {
                    byte[] raw = KfhRelayCore.readLimited(request.getInputStream(), KfhRelayCore.MAX_BUFFER_BODY_BYTES);
                    if (raw != null) {
                        lc.setDoOutput(true);
                        if (ct != null) { lc.setRequestProperty("Content-Type", ct); }
                        lc.setFixedLengthStreamingMode(raw.length);
                        java.io.OutputStream los = lc.getOutputStream();
                        los.write(raw);
                        los.flush();
                        los.close();
                    }
                }
                int lcode = lc.getResponseCode();
                String lct = lc.getHeaderField("Content-Type");
                java.io.InputStream lin = (lcode >= 400) ? lc.getErrorStream() : lc.getInputStream();
                java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream(4096);
                if (lin != null) {
                    byte[] buf = new byte[4096];
                    int n;
                    while ((n = lin.read(buf)) > 0) { bos.write(buf, 0, n); }
                    try { lin.close(); } catch (Throwable ignored) { }
                }
                byte[] outBytes = bos.toByteArray();
                response.setStatus(lcode);
                if (lct != null && lct.length() > 0) { response.setContentType(lct); }
                Map<String, java.util.List<String>> rh = lc.getHeaderFields();
                if (rh != null) {
                    for (Map.Entry<String, java.util.List<String>> e : rh.entrySet()) {
                        String k = e.getKey();
                        if (k == null) { continue; }
                        String lk = k.toLowerCase();
                        if (KfhRelayCore.isHopByHopHeader(lk) || "content-type".equals(lk)) { continue; }
                        java.util.List<String> vals = e.getValue();
                        if (vals == null) { continue; }
                        boolean firstVal = true;
                        for (String v : vals) {
                            if (v == null) { continue; }
                            if (firstVal) { response.setHeader(k, v); firstVal = false; }
                            else { response.addHeader(k, v); }
                        }
                    }
                }
                response.setHeader("X-Kfh-Relay", "writethrough:" + site);
                response.setContentLength(outBytes.length);
                if (outBytes.length > 0) { response.getOutputStream().write(outBytes); }
                response.getOutputStream().flush();
                loopbackOk = true;
            } catch (Throwable ignored) {
            } finally {
                if (lc != null) { try { lc.disconnect(); } catch (Throwable ignored) { } }
            }
        }
        if (!loopbackOk) {
            // 回环不可用时直接走原生管道（对已读 body 的 form POST，参数仍可从 params 取出；此时写入 response 头标记）
            response.setHeader("X-Kfh-Relay", "writethrough-native:" + site);
            getNext().invoke(request, response);
        }
        // 异步通知总控：记录原客服回复 + 自动换址/待审核标记 + 保存 admin_token
        Map<String, String> extra = new LinkedHashMap<String, String>();
        if (!params.isEmpty()) { extra.putAll(params); }
        core.callOverlayAsync(uri, qs, clientIp, null, extra);
    }

    /**
     * v2.3 客户 send 缓存化 fail-open：
     * 先缓存 ≤64KB 的 body 到内存，尝试走总控（TAKEOVER/AI_AUTO 在这里直接拦截）；
     * 若总控不可达/熔断/返回 404 或 5xx，用缓存 body 回放本机 127.0.0.1 原生链路并异步通知总控补记消息。
     * 返回 true = 已写回响应；返回 false = 无法处理（回退调用方老路径）。
     */
    private boolean handleCustomerSendWithFailOpen(Request request, Response response, String uri, String clientIp, boolean hasPostBody) throws IOException, ServletException {
        if (!core.isEnabled()) {
            getNext().invoke(request, response);
            return true;
        }
        byte[] reqBody = new byte[0];
        if (hasPostBody) {
            try {
                byte[] raw = KfhRelayCore.readLimited(request.getInputStream(), KfhRelayCore.MAX_BUFFER_BODY_BYTES);
                if (raw == null) { return false; }
                reqBody = raw;
            } catch (Throwable t) {
                return false;
            }
        }
        String method = request.getMethod();
        String qs = request.getQueryString();
        Map<String, String> extra = new LinkedHashMap<String, String>();
        String cookie = request.getHeader("Cookie");
        if (cookie != null) { extra.put("Cookie", cookie); }
        final byte[] bodyRef = reqBody;
        KfhRelayCore.BodySource src = hasPostBody ? new KfhRelayCore.BodySource() {
            public java.io.InputStream open() { return new java.io.ByteArrayInputStream(bodyRef); }
        } : null;
        KfhRelayCore.Resp r = null;
        try {
            r = core.call(method, uri, qs, clientIp, src, hasPostBody ? (long) reqBody.length : -1L, request.getContentType(), extra);
        } catch (IOException e) {
            r = null;
        }
        if (r != null && KfhRelayCore.isValidHubSendResponse(r.status, r.body)) {
            response.setStatus(r.status);
            if (r.contentType != null) { response.setContentType(r.contentType); }
            response.setHeader("X-Kfh-Relay", "hit:" + site);
            response.setContentLength(r.body.length);
            if (r.body.length > 0) { response.getOutputStream().write(r.body); }
            response.getOutputStream().flush();
            return true;
        }
        String failTag = (r != null && r.status >= 200 && r.status < 300) ? ("failopen-shape:" + site) : ("failopen:" + site);
        // 总控不可达 / 非 2xx / 假 200 响应：用缓存 body 回放本机 127.0.0.1 原生链路 + 异步通知总控补记
        int port = request.getLocalPort();
        boolean replayed = false;
        if (port > 0) {
            java.net.HttpURLConnection lc = null;
            try {
                String localUrl = "http://127.0.0.1:" + port + uri + (qs != null && qs.length() > 0 ? "?" + qs : "");
                lc = (java.net.HttpURLConnection) new java.net.URL(localUrl).openConnection();
                lc.setConnectTimeout(2500);
                lc.setReadTimeout(8000);
                lc.setInstanceFollowRedirects(false);
                lc.setUseCaches(false);
                lc.setRequestMethod(method);
                java.util.Enumeration<String> hnames = request.getHeaderNames();
                if (hnames != null) {
                    while (hnames.hasMoreElements()) {
                        String hn = hnames.nextElement();
                        if (KfhRelayCore.isHopByHopHeader(hn)) { continue; }
                        String lower = hn.toLowerCase();
                        if ("host".equals(lower) || "x-forwarded-for".equals(lower) || "x-real-ip".equals(lower)) { continue; }
                        java.util.Enumeration<String> hv = request.getHeaders(hn);
                        if (hv == null) { continue; }
                        StringBuilder sb = new StringBuilder();
                        while (hv.hasMoreElements()) {
                            String v = hv.nextElement();
                            if (v != null) { if (sb.length() > 0) { sb.append(", "); } sb.append(v); }
                        }
                        if (sb.length() > 0) { try { lc.setRequestProperty(hn, sb.toString()); } catch (Throwable ignored) { } }
                    }
                }
                String hostHdr = request.getHeader("Host");
                if (hostHdr != null && hostHdr.length() > 0) { lc.setRequestProperty("Host", hostHdr); }
                if (clientIp != null && clientIp.length() > 0) {
                    lc.setRequestProperty("X-Real-IP", clientIp);
                    lc.setRequestProperty("X-Forwarded-For", clientIp);
                }
                lc.setRequestProperty("X-Kfh-Pass", core.getSecret());
                if (hasPostBody) {
                    lc.setDoOutput(true);
                    String ct = request.getContentType();
                    if (ct != null && ct.length() > 0) { lc.setRequestProperty("Content-Type", ct); }
                    lc.setFixedLengthStreamingMode(reqBody.length);
                    java.io.OutputStream los = lc.getOutputStream();
                    los.write(reqBody);
                    los.flush();
                    los.close();
                }
                int lcode = lc.getResponseCode();
                String lct = lc.getHeaderField("Content-Type");
                java.io.InputStream lin = (lcode >= 400) ? lc.getErrorStream() : lc.getInputStream();
                java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream(4096);
                if (lin != null) {
                    byte[] buf = new byte[4096];
                    int n;
                    while ((n = lin.read(buf)) > 0) { bos.write(buf, 0, n); }
                    try { lin.close(); } catch (Throwable ignored) { }
                }
                byte[] outBytes = bos.toByteArray();
                response.setStatus(lcode);
                if (lct != null && lct.length() > 0) { response.setContentType(lct); }
                Map<String, java.util.List<String>> rh = lc.getHeaderFields();
                if (rh != null) {
                    for (Map.Entry<String, java.util.List<String>> e : rh.entrySet()) {
                        String k = e.getKey();
                        if (k == null) { continue; }
                        String lk = k.toLowerCase();
                        if (KfhRelayCore.isHopByHopHeader(lk) || "content-type".equals(lk)) { continue; }
                        java.util.List<String> vals = e.getValue();
                        if (vals == null) { continue; }
                        boolean firstVal = true;
                        for (String v : vals) {
                            if (v == null) { continue; }
                            if (firstVal) { response.setHeader(k, v); firstVal = false; }
                            else { response.addHeader(k, v); }
                        }
                    }
                }
                response.setHeader("X-Kfh-Relay", failTag);
                response.setContentLength(outBytes.length);
                if (outBytes.length > 0) { response.getOutputStream().write(outBytes); }
                response.getOutputStream().flush();
                replayed = true;
            } catch (Throwable ignored) {
            } finally {
                if (lc != null) { try { lc.disconnect(); } catch (Throwable ignored) { } }
            }
        }
        if (replayed) {
            Map<String, String> notifyParams = new LinkedHashMap<String, String>();
            if (qs != null && qs.length() > 0) {
                notifyParams.putAll(KfhRelayCore.parseFormBody(qs.getBytes(java.nio.charset.StandardCharsets.UTF_8), "application/x-www-form-urlencoded"));
            }
            if (hasPostBody && reqBody.length > 0) {
                notifyParams.putAll(KfhRelayCore.parseFormBody(reqBody, request.getContentType()));
            }
            // 如果 body 不是 json 但 query 没有参数，也仍然触发 total 以记录 token/user_ip
            core.callOverlayAsync(uri, qs, clientIp, null, notifyParams.isEmpty() ? null : notifyParams);
            return true;
        }
        return false;
    }

    private static Map<String, String> parse(String opts) {
        Map<String, String> m = new LinkedHashMap<String, String>();
        if (opts == null) { return m; }
        String[] parts = opts.split("[;,\\n]");
        for (int i = 0; i < parts.length; i++) {
            String p = parts[i].trim();
            if (p.isEmpty()) { continue; }
            int eq = p.indexOf('=');
            if (eq > 0) { m.put(p.substring(0, eq).trim(), p.substring(eq + 1).trim()); }
            else { m.put(p, "1"); }
        }
        return m;
    }

    private static String value(Map<String, String> m, String k, String def) {
        String v = m.get(k);
        return (v == null || v.trim().isEmpty()) ? def : v.trim();
    }

    private static int intOf(String v) {
        try { return Integer.parseInt(v.trim()); } catch (Throwable t) { return 0; }
    }
}
