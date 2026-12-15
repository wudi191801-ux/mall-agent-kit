package kfh;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.security.cert.X509Certificate;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * 安装握手（纯 JDK 8，无第三方依赖）。
 *
 * 所有站点参数一律由「安装时从外部传入」，本类不做任何 JVM 环境探测
 * （不猜 IP、不猜端口、不猜容器类型），只负责把外部填好的参数提交给中控校验，
 * 并把中控下发的凭证原样返回。
 *
 *   hub=https://<接收域名>   —— 中控数据接收地址（必填）
 *   key=<接入校验码>          —— 与中控全局设置里的一致（必填）
 *   api=<目标站回源地址>      —— 中控回查原站用（必填）
 *   admin=<后台接口根地址>    —— 可选，缺省同 api
 *   site=<站点ID>             —— 可选，缺省由中控按 api 生成
 *   name=<显示名>             —— 可选
 *   group=<分组名>            —— 可选
 *   adapter=<程序类型>        —— 可选，缺省由各安装器固定
 *
 * 成功返回 site_id + secret（一机一密），失败返回 code!=ENROLL_OK。
 */
public final class KfhEnroll {

    public static final class Result {
        public boolean ok;
        public String code = "";
        public String msg = "";
        public String siteId = "";
        public String secret = "";
        public String raw = "";
    }

    private KfhEnroll() { }

    /** 无证书校验的 SSLContext（仅用于 insecure=1 的自签证书场景）。 */
    private static SSLContext trustAllContext() throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, new TrustManager[]{ new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] c, String a) { }
            public void checkServerTrusted(X509Certificate[] c, String a) { }
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        }}, new java.security.SecureRandom());
        return ctx;
    }

    private static String trimSlash(String s) {
        String v = s == null ? "" : s.trim();
        while (v.endsWith("/")) { v = v.substring(0, v.length() - 1); }
        return v;
    }

    /**
     * 向中控提交注册。
     *
     * @param hub      中控接收地址，如 https://example.online
     * @param params   外部传入的安装参数（key/api/admin/site/name/group/adapter）
     * @param insecure 是否跳过证书校验
     */
    public static Result register(String hub, Map<String, String> params, boolean insecure) {
        Result r = new Result();
        String base = trimSlash(hub);
        if (base.isEmpty()) {
            r.code = "NO_HUB";
            r.msg = "未提供 hub=";
            return r;
        }
        String key = params.get("key") == null ? "" : params.get("key").trim();
        if (key.isEmpty()) {
            r.code = "NO_KEY";
            r.msg = "未提供 key=";
            return r;
        }

        Map<String, String> form = new LinkedHashMap<String, String>();
        form.put("key", key);
        putIfNotEmpty(form, "api", params.get("api"));
        putIfNotEmpty(form, "admin", params.get("admin"));
        putIfNotEmpty(form, "site", params.get("site"));
        putIfNotEmpty(form, "name", params.get("name"));
        putIfNotEmpty(form, "group", params.get("group"));
        form.put("adapter", params.get("adapter") == null ? "dm_onlinechat" : params.get("adapter").trim());

        HttpURLConnection conn = null;
        try {
            StringBuilder body = new StringBuilder();
            for (Map.Entry<String, String> e : form.entrySet()) {
                if (body.length() > 0) { body.append('&'); }
                body.append(URLEncoder.encode(e.getKey(), "UTF-8"))
                    .append('=')
                    .append(URLEncoder.encode(e.getValue() == null ? "" : e.getValue(), "UTF-8"));
            }
            byte[] payload = body.toString().getBytes("UTF-8");

            conn = (HttpURLConnection) new URL(base + "/agent/register").openConnection();
            if (insecure && conn instanceof HttpsURLConnection) {
                ((HttpsURLConnection) conn).setSSLSocketFactory(trustAllContext().getSocketFactory());
                ((HttpsURLConnection) conn).setHostnameVerifier(new javax.net.ssl.HostnameVerifier() {
                    public boolean verify(String h, javax.net.ssl.SSLSession s) { return true; }
                });
            }
            conn.setConnectTimeout(8000);
            conn.setReadTimeout(15000);
            conn.setInstanceFollowRedirects(false);
            conn.setUseCaches(false);
            conn.setDoOutput(true);
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Connection", "close");
            conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
            conn.setRequestProperty("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36");
            conn.setFixedLengthStreamingMode(payload.length);
            OutputStream os = conn.getOutputStream();
            try {
                os.write(payload);
                os.flush();
            } finally {
                try { os.close(); } catch (Throwable ignored) { }
            }

            int status = conn.getResponseCode();
            InputStream in = status >= 400 ? conn.getErrorStream() : conn.getInputStream();
            String text = in == null ? "" : new String(readAll(in), "UTF-8");
            r.raw = text;

            r.code = jsonValue(text, "code");
            r.msg = jsonValue(text, "msg");
            r.siteId = jsonValue(text, "site_id");
            r.secret = jsonValue(text, "secret");
            r.ok = "ENROLL_OK".equals(r.code) && r.siteId.length() > 0;
            if (!r.ok && r.msg.isEmpty()) {
                r.msg = status >= 400 ? ("HTTP " + status + " " + text) : text;
            }
            return r;
        } catch (Throwable t) {
            r.code = "NET_ERROR";
            r.msg = String.valueOf(t);
            return r;
        } finally {
            if (conn != null) { try { conn.disconnect(); } catch (Throwable ignored) { } }
        }
    }

    /** 注册成功后按中控下发的心跳间隔回报一次（可选，失败不影响分流）。 */
    public static void heartbeat(String hub, String siteId, String secret, String adapter, boolean insecure) {
        String base = trimSlash(hub);
        if (base.isEmpty() || siteId == null || siteId.isEmpty()) { return; }
        HttpURLConnection conn = null;
        try {
            StringBuilder body = new StringBuilder();
            body.append("site_id=").append(URLEncoder.encode(siteId, "UTF-8"));
            body.append("&adapter=").append(URLEncoder.encode(adapter == null ? "" : adapter, "UTF-8"));
            byte[] payload = body.toString().getBytes("UTF-8");

            conn = (HttpURLConnection) new URL(base + "/agent/heartbeat").openConnection();
            if (insecure && conn instanceof HttpsURLConnection) {
                ((HttpsURLConnection) conn).setSSLSocketFactory(trustAllContext().getSocketFactory());
                ((HttpsURLConnection) conn).setHostnameVerifier(new javax.net.ssl.HostnameVerifier() {
                    public boolean verify(String h, javax.net.ssl.SSLSession s) { return true; }
                });
            }
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(8000);
            conn.setUseCaches(false);
            conn.setDoOutput(true);
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Connection", "close");
            conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
            conn.setRequestProperty("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36");
            conn.setRequestProperty("X-Kfh-Pass", secret == null ? "" : secret);
            conn.setFixedLengthStreamingMode(payload.length);
            OutputStream os = conn.getOutputStream();
            try {
                os.write(payload);
                os.flush();
            } finally {
                try { os.close(); } catch (Throwable ignored) { }
            }
            try { conn.getResponseCode(); } catch (Throwable ignored) { }
        } catch (Throwable ignored) {
        } finally {
            if (conn != null) { try { conn.disconnect(); } catch (Throwable ignored) { } }
        }
    }

    private static void putIfNotEmpty(Map<String, String> m, String k, String v) {
        if (v != null && !v.trim().isEmpty()) { m.put(k, v.trim()); }
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream(4096);
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) > 0) { bos.write(buf, 0, n); }
        return bos.toByteArray();
    }

    /** 极简 JSON 取值：只处理扁平的 "key":"value" 字符串字段，足够读回执。 */
    static String jsonValue(String json, String key) {
        if (json == null || key == null) { return ""; }
        String needle = "\"" + key + "\"";
        int i = json.indexOf(needle);
        if (i < 0) { return ""; }
        int colon = json.indexOf(':', i + needle.length());
        if (colon < 0) { return ""; }
        int p = colon + 1;
        while (p < json.length() && Character.isWhitespace(json.charAt(p))) { p++; }
        if (p >= json.length()) { return ""; }
        char c = json.charAt(p);
        if (c == '"') {
            StringBuilder sb = new StringBuilder();
            p++;
            while (p < json.length()) {
                char ch = json.charAt(p);
                if (ch == '\\' && p + 1 < json.length()) {
                    char nx = json.charAt(p + 1);
                    if (nx == '"' || nx == '\\' || nx == '/') { sb.append(nx); p += 2; continue; }
                    if (nx == 'n') { sb.append('\n'); p += 2; continue; }
                    if (nx == 'r') { sb.append('\r'); p += 2; continue; }
                    if (nx == 't') { sb.append('\t'); p += 2; continue; }
                    sb.append(nx); p += 2; continue;
                }
                if (ch == '"') { break; }
                sb.append(ch);
                p++;
            }
            return sb.toString();
        }
        int start = p;
        while (p < json.length()) {
            char ch = json.charAt(p);
            if (ch == ',' || ch == '}' || ch == ']' || Character.isWhitespace(ch)) { break; }
            p++;
        }
        return json.substring(start, p).trim();
    }
}
