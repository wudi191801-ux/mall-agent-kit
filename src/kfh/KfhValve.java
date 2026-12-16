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
        return "kfh-relay-valve/2.2 site=" + site + " host=" + core.getHost();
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

        // v2.2 读接口本机优先模式：先走本机 127.0.0.1 直取原站真实 JSON（绕过公网门面/WAF），再出网叠加；总控不可达时直接写回原站 JSON
        if (core.isReadOverlayEndpoint(path) && core.getSecret() != null && !core.getSecret().isEmpty()
                && ("GET".equalsIgnoreCase(method) || ("POST".equalsIgnoreCase(method) && request.getContentLengthLong() <= 0L))) {
            if (handleLocalFirstOverlay(request, response, uri, clientIp)) {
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

    private boolean handleLocalFirstOverlay(Request request, Response response, String uri, String clientIp) throws IOException {
        int port = request.getLocalPort();
        if (port <= 0) { return false; }
        String qs = request.getQueryString();
        String localUrl = "http://127.0.0.1:" + port + uri + (qs != null && qs.length() > 0 ? "?" + qs : "");
        java.net.HttpURLConnection lc = null;
        try {
            lc = (java.net.HttpURLConnection) new java.net.URL(localUrl).openConnection();
            lc.setConnectTimeout(2000);
            lc.setReadTimeout(6000);
            lc.setInstanceFollowRedirects(false);
            lc.setUseCaches(false);
            lc.setRequestMethod(request.getMethod());
            lc.setRequestProperty("Connection", "close");
            lc.setRequestProperty("X-Kfh-Pass", core.getSecret());
            String hostHdr = request.getHeader("Host");
            if (hostHdr != null && hostHdr.length() > 0) { lc.setRequestProperty("Host", hostHdr); }
            String cookie = request.getHeader("Cookie");
            if (cookie != null && cookie.length() > 0) { lc.setRequestProperty("Cookie", cookie); }
            if (clientIp != null && clientIp.length() > 0) {
                lc.setRequestProperty("X-Real-IP", clientIp);
                lc.setRequestProperty("X-Forwarded-For", clientIp);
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
            byte[] originBytes = bos.toByteArray();
            byte[] outBytes = originBytes;
            String relayTag = "local:" + site;
            if (lcode == 200 && originBytes.length > 1) {
                byte[] overlaid = core.callOverlay(uri, qs, clientIp, originBytes);
                if (overlaid != null && overlaid.length > 0) {
                    outBytes = overlaid;
                    relayTag = "overlay:" + site;
                    if (lct == null || lct.isEmpty()) { lct = "application/json;charset=UTF-8"; }
                } else {
                    relayTag = "local-fallback:" + site;
                }
            }
            response.setStatus(lcode);
            if (lct != null && lct.length() > 0) { response.setContentType(lct); }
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
