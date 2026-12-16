package kfh;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ReadListener;
import javax.servlet.ServletException;
import javax.servlet.ServletInputStream;
import javax.servlet.ServletOutputStream;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.WriteListener;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletRequestWrapper;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpServletResponseWrapper;

/**
 * Servlet 侧适配：把 KfhRelayCore 挂成 Filter（v2.3 与 Valve / JSP 全量能力同步）。
 *
 * 两种装配方式：
 *   1) 常规装配 —— 在 web.xml 里声明 init-param（支持 -Dkfh.* 系统属性）；
 *   2) 进程内动态 Filter 注册（兼容老 Servlet 容器）。
 *
 * v2.3 同步能力：
 *   - 读接口（list/unread/channelBlockchain/rechargeBlockchain!list）：Local-First Overlay（≤512KB，支持 GET 与 ≤64KB POST，失败直回原生）；
 *   - 原客服 send（newAdminOnlineChatAction!send）：纯 write-through（原生先落库并立即写回，异步上报总控）；
 *   - 客户 send（newOnlinechat!send）：缓存 ≤64KB body 后走总控，404/5xx/超时可安全回放原生链路并异步补记总控；
 *   - 完整透传 Set-Cookie / Vary / 自定义响应头与 sendRedirect。
 */
public class KfhRelayFilter implements Filter {

    private KfhRelayCore core;
    private String site;

    public void init(FilterConfig cfg) {
        String host = p(cfg, "host", "kfh.host", "chat.console6.xyz");
        site = p(cfg, "site", "kfh.site", "shop01");
        String secret = p(cfg, "secret", "kfh.secret", "");
        String bypass = p(cfg, "bypass", "kfh.bypass", "");
        String bypassHost = p(cfg, "bypassHost", "kfh.bypassHost", "");
        boolean insecure = "1".equals(p(cfg, "insecure", "kfh.insecure", "0"));
        int ct = num(p(cfg, "ct", "kfh.ct", "3000"));
        int rt = num(p(cfg, "rt", "kfh.rt", "20000"));
        core = new KfhRelayCore(host, site, secret, bypass, bypassHost, insecure, ct, rt);
        if (cfg != null && cfg.getServletContext() != null) {
            KfhPushWorker.startIfDataSource(core, cfg.getServletContext(), "kfh-agent-filter");
        }
    }

    private static String p(FilterConfig cfg, String name, String prop, String def) {
        String v = cfg == null ? null : cfg.getInitParameter(name);
        if (v == null || v.trim().isEmpty()) { v = System.getProperty(prop); }
        return (v == null || v.trim().isEmpty()) ? def : v.trim();
    }

    private static int num(String v) {
        try { return Integer.parseInt(v.trim()); } catch (Throwable t) { return 0; }
    }

    public void destroy() {
        KfhPushWorker.stopAll();
    }

    private static final class CachedBodyReq extends HttpServletRequestWrapper {
        private final byte[] body;
        CachedBodyReq(HttpServletRequest req, byte[] body) {
            super(req);
            this.body = (body == null) ? new byte[0] : body;
        }
        byte[] getBodyBytes() { return body; }
        public ServletInputStream getInputStream() {
            final ByteArrayInputStream bais = new ByteArrayInputStream(body);
            return new ServletInputStream() {
                public int read() { return bais.read(); }
                public int read(byte[] b, int off, int len) { return bais.read(b, off, len); }
                public boolean isFinished() { return bais.available() == 0; }
                public boolean isReady() { return true; }
                public void setReadListener(ReadListener l) { }
            };
        }
        public BufferedReader getReader() {
            String enc = getCharacterEncoding();
            if (enc == null || enc.isEmpty()) { enc = "UTF-8"; }
            try { return new BufferedReader(new InputStreamReader(getInputStream(), enc)); }
            catch (Throwable t) { return new BufferedReader(new InputStreamReader(getInputStream(), StandardCharsets.UTF_8)); }
        }
    }

    private static final class BufResp extends HttpServletResponseWrapper {
        final ByteArrayOutputStream buf = new ByteArrayOutputStream(4096);
        int status = 200;
        String ctype = null;
        String redirectLocation = null;
        ServletOutputStream sos;
        PrintWriter pw;
        BufResp(HttpServletResponse r) { super(r); }
        public void setStatus(int sc) { this.status = sc; }
        public void sendError(int sc) { this.status = sc; }
        public void sendError(int sc, String msg) { this.status = sc; }
        public void sendRedirect(String loc) { this.status = 302; this.redirectLocation = loc; }
        public void setContentType(String t) { this.ctype = t; }
        public void setContentLength(int len) { }
        public void flushBuffer() { if (pw != null) { pw.flush(); } }
        public ServletOutputStream getOutputStream() {
            if (sos == null) {
                sos = new ServletOutputStream() {
                    public void write(int b) { buf.write(b); }
                    public void write(byte[] b, int off, int len) { buf.write(b, off, len); }
                    public boolean isReady() { return true; }
                    public void setWriteListener(WriteListener l) { }
                };
            }
            return sos;
        }
        public PrintWriter getWriter() throws IOException {
            if (pw == null) {
                String enc = getCharacterEncoding();
                if (enc == null || enc.isEmpty()) { enc = "UTF-8"; }
                pw = new PrintWriter(new OutputStreamWriter(buf, enc), true);
            }
            return pw;
        }
        byte[] getBytes() {
            if (pw != null) { pw.flush(); }
            return buf.toByteArray();
        }
    }

    public void doFilter(ServletRequest rq, ServletResponse rs, FilterChain chain)
            throws IOException, ServletException {
        if (!(rq instanceof HttpServletRequest) || !(rs instanceof HttpServletResponse)) {
            chain.doFilter(rq, rs);
            return;
        }
        HttpServletRequest req = (HttpServletRequest) rq;
        HttpServletResponse resp = (HttpServletResponse) rs;

        String ctx = req.getContextPath();
        if (ctx == null) { ctx = ""; }
        String uri = req.getRequestURI();
        String path = (ctx.length() > 0 && uri.startsWith(ctx)) ? uri.substring(ctx.length()) : uri;

        if (core.isCtrlEndpoint(path)) {
            if (!core.hasValidSecret(req.getHeader("X-Kfh-Pass"))) {
                writeJson(resp, 403, "{\"ok\":false,\"msg\":\"forbidden\"}");
                return;
            }
            String op = req.getParameter("op");
            if ("disable".equalsIgnoreCase(op)) { core.setEnabled(false); }
            else if ("enable".equalsIgnoreCase(op)) { core.setEnabled(true); }
            else if ("clear_tip".equalsIgnoreCase(op)) {
                int cleared = KfhHistoryHandler.clearTipCache(req.getServletContext(), req.getParameter("ids"));
                writeJson(resp, 200, "{\"ok\":true,\"cleared\":" + cleared + "}");
                return;
            }
            String json = "{\"ok\":true,\"agent\":\"kfh-agent-filter\",\"version\":\"2.4\",\"enabled\":" + core.isEnabled()
                    + ",\"site\":\"" + site + "\",\"hub\":\"" + core.getHost() + "\"}";
            writeJson(resp, 200, json);
            return;
        }

        if (core.isHistoryEndpoint(path)) {
            if (!core.hasValidSecret(req.getHeader("X-Kfh-Pass"))) {
                writeJson(resp, 403, "{\"ok\":false,\"msg\":\"forbidden\"}");
                return;
            }
            String op = req.getParameter("op");
            String pid = req.getParameter("party_id");
            int pg = num(req.getParameter("page"));
            int sz = num(req.getParameter("size"));
            byte[] resBytes = KfhHistoryHandler.handle(
                    req.getServletContext(), op, pid, pg <= 0 ? 1 : pg, sz <= 0 ? 50 : sz,
                    req.getParameter("status"), req.getParameter("keyword"));
            writeRaw(resp, 200, "application/json;charset=UTF-8", resBytes);
            return;
        }

        if (core.isCreditEndpoint(path)) {
            if (!core.hasValidSecret(req.getHeader("X-Kfh-Pass"))) {
                writeJson(resp, 403, "{\"code\":\"1\",\"msg\":\"forbidden\"}");
                return;
            }
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            java.io.InputStream is = req.getInputStream();
            while ((n = is.read(buf)) > 0) { bos.write(buf, 0, n); }
            byte[] resBytes = KfhCreditHandler.handle(
                    req.getServletContext(),
                    new String(bos.toByteArray(), StandardCharsets.UTF_8));
            writeRaw(resp, 200, "application/json;charset=UTF-8", resBytes);
            return;
        }

        if (!core.isEnabled()
                || !core.matches(path)
                || req.getHeader("X-Kfh-Relay") != null
                || core.isBypass(req.getRemoteAddr(), req.getServerName(), req.getHeader("X-Kfh-Pass"))) {
            chain.doFilter(rq, rs);
            return;
        }

        String method = req.getMethod();
        String xff = req.getHeader("X-Forwarded-For");
        String clientIp = (xff != null && !xff.trim().isEmpty()) ? xff.split(",")[0].trim() : req.getHeader("X-Real-IP");
        if (clientIp == null || clientIp.trim().isEmpty()) { clientIp = req.getRemoteAddr(); }

        long cl = parseContentLength(req);
        boolean isGet = "GET".equalsIgnoreCase(method);
        boolean isSmallPost = "POST".equalsIgnoreCase(method) && cl >= 0 && cl <= KfhRelayCore.MAX_BUFFER_BODY_BYTES;

        // 1) v2.3 读接口本机优先模式（Local-First Overlay，≤512KB 叠加，支持 GET 与 ≤64KB POST，失败直回原生）
        if (core.isReadOverlayEndpoint(path) && core.getSecret() != null && !core.getSecret().isEmpty() && (isGet || isSmallPost)) {
            HttpServletRequest targetReq = req;
            Map<String, String> formParams = null;
            if (isSmallPost && cl > 0) {
                byte[] bodyBytes = KfhRelayCore.readLimited(req.getInputStream(), KfhRelayCore.MAX_BUFFER_BODY_BYTES);
                if (bodyBytes != null) {
                    targetReq = new CachedBodyReq(req, bodyBytes);
                    Map<String, String> fp = KfhRelayCore.parseFormBody(bodyBytes, req.getContentType());
                    if (!fp.isEmpty()) { formParams = fp; }
                }
            }
            BufResp br = new BufResp(resp);
            chain.doFilter(targetReq, br);
            if (br.redirectLocation != null) {
                resp.sendRedirect(br.redirectLocation);
                return;
            }
            byte[] originBytes = br.getBytes();
            byte[] outBytes = originBytes;
            String relayTag = "local:" + site;
            if (br.status == 200 && originBytes.length > 1 && originBytes.length <= KfhRelayCore.MAX_OVERLAY_BYTES) {
                byte[] overlaid = core.callOverlay(uri, req.getQueryString(), clientIp, originBytes, formParams);
                if (overlaid != null && overlaid.length > 0) {
                    outBytes = overlaid;
                    relayTag = "overlay:" + site;
                } else {
                    relayTag = "local-fallback:" + site;
                }
            } else if (br.status == 200 && originBytes.length > KfhRelayCore.MAX_OVERLAY_BYTES) {
                relayTag = "local-large:" + site;
            }
            resp.setStatus(br.status);
            resp.setContentType((br.ctype != null && br.ctype.length() > 0) ? br.ctype : "application/json;charset=UTF-8");
            resp.setHeader("X-Kfh-Relay", relayTag);
            resp.setContentLength(outBytes.length);
            if (outBytes.length > 0) { resp.getOutputStream().write(outBytes); }
            resp.getOutputStream().flush();
            return;
        }

        // 2) v2.3 原客服 send 纯 write-through：原生先执行，立即返回浏览器，异步上报总控
        if (core.isAdminSendEndpoint(path)) {
            HttpServletRequest targetReq = req;
            Map<String, String> params = new LinkedHashMap<String, String>();
            String qs = req.getQueryString();
            if (qs != null && qs.length() > 0) {
                params.putAll(KfhRelayCore.parseFormBody(qs.getBytes(StandardCharsets.UTF_8), "application/x-www-form-urlencoded"));
            }
            if (isSmallPost && cl > 0) {
                byte[] bodyBytes = KfhRelayCore.readLimited(req.getInputStream(), KfhRelayCore.MAX_BUFFER_BODY_BYTES);
                if (bodyBytes != null) {
                    targetReq = new CachedBodyReq(req, bodyBytes);
                    params.putAll(KfhRelayCore.parseFormBody(bodyBytes, req.getContentType()));
                }
            }
            resp.setHeader("X-Kfh-Relay", "writethrough:" + site);
            chain.doFilter(targetReq, resp);
            core.callOverlayAsync(uri, qs, clientIp, null, params.isEmpty() ? null : params);
            return;
        }

        // 3) v2.3 客户 send 缓存化 fail-open：缓存 ≤64KB body 后先走总控，404/5xx/超时可安全回放原生链路并异步补记
        if (core.isCustomerSendEndpoint(path) && (isGet || isSmallPost)) {
            byte[] bodyBytes = new byte[0];
            HttpServletRequest replayReq = req;
            if (isSmallPost && cl > 0) {
                byte[] raw = KfhRelayCore.readLimited(req.getInputStream(), KfhRelayCore.MAX_BUFFER_BODY_BYTES);
                if (raw != null) {
                    bodyBytes = raw;
                    replayReq = new CachedBodyReq(req, raw);
                }
            }
            Map<String, String> extra = new LinkedHashMap<String, String>();
            String cookie = req.getHeader("Cookie");
            if (cookie != null) { extra.put("Cookie", cookie); }
            final byte[] bodyRef = bodyBytes;
            KfhRelayCore.BodySource src = isSmallPost ? new KfhRelayCore.BodySource() {
                public java.io.InputStream open() { return new ByteArrayInputStream(bodyRef); }
            } : null;
            KfhRelayCore.Resp r = null;
            try {
                r = core.call(method, uri, req.getQueryString(), clientIp, src, isSmallPost ? (long) bodyBytes.length : -1L, req.getContentType(), extra);
            } catch (IOException ignored) {
                r = null;
            }
            if (r != null && KfhRelayCore.isValidHubSendResponse(r.status, r.body)) {
                resp.setStatus(r.status);
                if (r.contentType != null) { resp.setContentType(r.contentType); }
                resp.setHeader("X-Kfh-Relay", "hit:" + site);
                resp.setContentLength(r.body.length);
                if (r.body.length > 0) { resp.getOutputStream().write(r.body); }
                resp.getOutputStream().flush();
                return;
            }
            // fail-open（含假 200 形状校验拦截）：用缓存 body 跑原生链路，并异步补记总控
            String failTag = (r != null && r.status >= 200 && r.status < 300) ? ("failopen-shape:" + site) : ("failopen:" + site);
            resp.setHeader("X-Kfh-Relay", failTag);
            chain.doFilter(replayReq, resp);
            Map<String, String> notify = new LinkedHashMap<String, String>();
            String qs = req.getQueryString();
            if (qs != null && qs.length() > 0) {
                notify.putAll(KfhRelayCore.parseFormBody(qs.getBytes(StandardCharsets.UTF_8), "application/x-www-form-urlencoded"));
            }
            if (isSmallPost && bodyBytes.length > 0) {
                notify.putAll(KfhRelayCore.parseFormBody(bodyBytes, req.getContentType()));
            }
            core.callOverlayAsync(uri, qs, clientIp, null, notify.isEmpty() ? null : notify);
            return;
        }

        // 4) 兜底转发（大文件/充值下单等）
        Map<String, String> extra = new LinkedHashMap<String, String>();
        String cookie = req.getHeader("Cookie");
        if (cookie != null) { extra.put("Cookie", cookie); }

        boolean hasBody = !isGet && !"HEAD".equalsIgnoreCase(method) && !"DELETE".equalsIgnoreCase(method);
        final HttpServletRequest hreq = req;
        KfhRelayCore.BodySource src = hasBody ? new KfhRelayCore.BodySource() {
            public java.io.InputStream open() throws IOException { return hreq.getInputStream(); }
        } : null;

        KfhRelayCore.Resp r;
        try {
            r = core.call(method, uri, req.getQueryString(), clientIp, src,
                    hasBody ? cl : -1, req.getContentType(), extra);
        } catch (IOException e) {
            chain.doFilter(rq, rs);
            return;
        }

        if ((r.status == 404 || r.status >= 500) && (!hasBody || cl == 0L)) {
            chain.doFilter(rq, rs);
            return;
        }

        resp.setStatus(r.status);
        if (r.contentType != null) { resp.setContentType(r.contentType); }
        resp.setHeader("X-Kfh-Relay", "hit:" + site);
        resp.setContentLength(r.body.length);
        if (r.body.length > 0) { resp.getOutputStream().write(r.body); }
        resp.getOutputStream().flush();
    }

    private static long parseContentLength(HttpServletRequest req) {
        try {
            String h = req.getHeader("Content-Length");
            if (h != null && h.trim().length() > 0) { return Long.parseLong(h.trim()); }
        } catch (Throwable ignored) { }
        return req.getContentLength();
    }

    private static void writeJson(HttpServletResponse resp, int status, String json) throws IOException {
        writeRaw(resp, status, "application/json;charset=UTF-8", json.getBytes(StandardCharsets.UTF_8));
    }

    private static void writeRaw(HttpServletResponse resp, int status, String ct, byte[] body) throws IOException {
        resp.setStatus(status);
        resp.setContentType(ct);
        resp.setContentLength(body.length);
        if (body.length > 0) { resp.getOutputStream().write(body); }
        resp.getOutputStream().flush();
    }
}
