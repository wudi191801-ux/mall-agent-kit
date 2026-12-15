package kfh;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * Servlet 侧适配：把 KfhRelayCore 挂成 Filter。
 *
 * 两种装配方式：
 *   1) 内存装配（kfh_mem.jsp / KfhAgent）—— 进程内反射注册，不写 web.xml、不重启；
 *   2) 常规装配 —— 在 web.xml 里声明 init-param 即可（留作"正规化"退路）。
 *
 * init 参数（也可用 -Dkfh.* 系统属性提供）：
 *   host      中控地址，如 chat.console6.xyz
 *   site      站点 ID，必须与中控后台配置的 site_id 一致
 *   secret    可选；请求头 X-Kfh-Pass 等于它时直通（中控侧显式回环标记）
 *   bypass    可选；逗号分隔的直通来源 IP（中控机 IP）
 *   insecure  可选；1 = 跳过 https 证书校验
 *   ct/rt     可选；连接/读取超时毫秒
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
    }

    private static String p(FilterConfig cfg, String name, String prop, String def) {
        String v = cfg == null ? null : cfg.getInitParameter(name);
        if (v == null || v.trim().isEmpty()) { v = System.getProperty(prop); }
        return (v == null || v.trim().isEmpty()) ? def : v.trim();
    }

    private static int num(String v) {
        try { return Integer.parseInt(v.trim()); } catch (Throwable t) { return 0; }
    }

    public void destroy() { }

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
                resp.setStatus(403);
                resp.setContentType("application/json;charset=UTF-8");
                byte[] err = "{\"ok\":false,\"msg\":\"forbidden\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
                resp.setContentLength(err.length);
                resp.getOutputStream().write(err);
                resp.getOutputStream().flush();
                return;
            }
            String op = req.getParameter("op");
            if ("disable".equalsIgnoreCase(op)) { core.setEnabled(false); }
            else if ("enable".equalsIgnoreCase(op)) { core.setEnabled(true); }
            String json = "{\"ok\":true,\"agent\":\"kfh-agent-filter\",\"enabled\":" + core.isEnabled()
                    + ",\"site\":\"" + site + "\",\"hub\":\"" + core.getHost() + "\"}";
            byte[] resBytes = json.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            resp.setStatus(200);
            resp.setContentType("application/json;charset=UTF-8");
            resp.setContentLength(resBytes.length);
            resp.getOutputStream().write(resBytes);
            resp.getOutputStream().flush();
            return;
        }

        if (core.isHistoryEndpoint(path)) {
            if (!core.hasValidSecret(req.getHeader("X-Kfh-Pass"))) {
                resp.setStatus(403);
                resp.setContentType("application/json;charset=UTF-8");
                byte[] err = "{\"ok\":false,\"msg\":\"forbidden\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
                resp.setContentLength(err.length);
                resp.getOutputStream().write(err);
                resp.getOutputStream().flush();
                return;
            }
            String op = req.getParameter("op");
            String pid = req.getParameter("party_id");
            int pg = num(req.getParameter("page"));
            int sz = num(req.getParameter("size"));
            byte[] resBytes = KfhHistoryHandler.handle(
                    req.getServletContext(), op, pid, pg <= 0 ? 1 : pg, sz <= 0 ? 50 : sz,
                    req.getParameter("status"), req.getParameter("keyword"));
            resp.setStatus(200);
            resp.setContentType("application/json;charset=UTF-8");
            resp.setContentLength(resBytes.length);
            resp.getOutputStream().write(resBytes);
            resp.getOutputStream().flush();
            return;
        }

        if (core.isCreditEndpoint(path)) {
            if (!core.hasValidSecret(req.getHeader("X-Kfh-Pass"))) {
                resp.setStatus(403);
                resp.setContentType("application/json;charset=UTF-8");
                byte[] err = "{\"code\":\"1\",\"msg\":\"forbidden\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
                resp.setContentLength(err.length);
                resp.getOutputStream().write(err);
                resp.getOutputStream().flush();
                return;
            }
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            java.io.InputStream is = req.getInputStream();
            while ((n = is.read(buf)) > 0) { bos.write(buf, 0, n); }
            byte[] resBytes = KfhCreditHandler.handle(
                    req.getServletContext(),
                    new String(bos.toByteArray(), java.nio.charset.StandardCharsets.UTF_8));
            resp.setStatus(200);
            resp.setContentType("application/json;charset=UTF-8");
            resp.setContentLength(resBytes.length);
            resp.getOutputStream().write(resBytes);
            resp.getOutputStream().flush();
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

        Map<String, String> extra = new LinkedHashMap<String, String>();
        String cookie = req.getHeader("Cookie");
        if (cookie != null) { extra.put("Cookie", cookie); }

        boolean hasBody = !"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method)
                && !"DELETE".equalsIgnoreCase(method);

        long cl = -1;
        try {
            String h = req.getHeader("Content-Length");
            if (h != null && h.trim().length() > 0) { cl = Long.parseLong(h.trim()); }
        } catch (Throwable ignored) { }

        final HttpServletRequest hreq = req;
        KfhRelayCore.BodySource src = hasBody ? new KfhRelayCore.BodySource() {
            public java.io.InputStream open() throws IOException { return hreq.getInputStream(); }
        } : null;

        KfhRelayCore.Resp r;
        try {
            r = core.call(method, uri, req.getQueryString(), clientIp, src,
                    hasBody ? cl : -1, req.getContentType(), extra);
        } catch (IOException e) {
            // fail-open：连接阶段就失败（中控挂了/DNS/端口不通），body 未被消费，
            // 直接回退到原生链路，客户侧完全无感。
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
}
