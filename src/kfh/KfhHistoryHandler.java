package kfh;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Timestamp;
import java.text.SimpleDateFormat;
import java.util.Enumeration;
import java.util.Map;
import javax.servlet.ServletContext;
import javax.sql.DataSource;

/**
 * 商城 JVM 内存直读聊天表（零 admin_token 依赖，多客服零影响）：
 *   - 通过 Spring WebApplicationContext 获取 DataSource，只读查询 T_ONLINECHAT_MESSAGE
 *   - op=userlist : 拉取最近有聊天记录的客户列表
 *   - op=messages : 拉取指定 party_id (或游客 IP) 的历史聊天记录
 */
public final class KfhHistoryHandler {

    private KfhHistoryHandler() { }

    public static byte[] handle(ServletContext sc, String op, String partyId, int page, int size) {
        return handle(sc, op, partyId, page, size, null, null);
    }

    public static byte[] handle(ServletContext sc, String op, String partyId, int page, int size, String status, String keyword) {
        try {
            DataSource ds = findDataSource(sc);
            if (ds == null) {
                return "{\"ok\":false,\"msg\":\"DataSource not found in Spring context\"}".getBytes(StandardCharsets.UTF_8);
            }
            if (size <= 0 || size > 200) { size = 50; }
            if (page <= 0) { page = 1; }
            if ("messages".equalsIgnoreCase(op)) {
                return queryMessages(ds, partyId == null ? "" : partyId.trim(), size).getBytes(StandardCharsets.UTF_8);
            }
            if ("resolve_token".equalsIgnoreCase(op)) {
                return resolveToken(ds, partyId == null ? "" : partyId.trim()).getBytes(StandardCharsets.UTF_8);
            }
            if ("recharges".equalsIgnoreCase(op)) {
                return queryRecharges(ds, partyId == null ? "" : partyId.trim(), page, size,
                        status == null ? "" : status.trim(), keyword == null ? "" : keyword.trim())
                        .getBytes(StandardCharsets.UTF_8);
            }
            return queryUserList(ds, page, size).getBytes(StandardCharsets.UTF_8);
        } catch (Throwable t) {
            return ("{\"ok\":false,\"msg\":\"" + esc(t.getClass().getSimpleName() + ": " + t.getMessage()) + "\"}")
                    .getBytes(StandardCharsets.UTF_8);
        }
    }

    private static String queryUserList(DataSource ds, int page, int size) throws Exception {
        int offset = (page - 1) * size;
        // 按 COALESCE(NULLIF(PARTY_ID,''), IP) 分组，关联 PAT_PARTY 拿真实客户账号 + T_MESSAGE_USER 拿原站备注
        // 注意：绝不取 T_ONLINECHAT_MESSAGE.USERNAME，因为 receive 行该列存的是平台客服账号（如 kefu003）而非客户昵称
        String sql = "SELECT agg.uid, p.USERNAME AS p_username, p.USERCODE AS p_usercode, "
                + "(SELECT mu.REMARKS FROM T_MESSAGE_USER mu "
                + " WHERE (mu.PARTY_ID = agg.uid OR mu.IP = agg.uid) "
                + "   AND mu.REMARKS IS NOT NULL AND mu.REMARKS != '' "
                + " ORDER BY mu.UPDATETIME DESC LIMIT 1) AS mu_remarks, "
                + "(SELECT mu.TARGET_USERNAME FROM T_MESSAGE_USER mu "
                + " WHERE (mu.PARTY_ID = agg.uid OR mu.IP = agg.uid) "
                + "   AND mu.TARGET_USERNAME IS NOT NULL AND mu.TARGET_USERNAME != '' "
                + " ORDER BY mu.UPDATETIME DESC LIMIT 1) AS mu_kf, "
                + "(SELECT m3.USERNAME FROM T_ONLINECHAT_MESSAGE m3 "
                + " WHERE COALESCE(NULLIF(m3.PARTY_ID,''), m3.IP) = agg.uid "
                + "   AND m3.SEND_RECEIVE = 'receive' "
                + "   AND m3.USERNAME IS NOT NULL AND m3.USERNAME != '' "
                + " ORDER BY m3.CREATE_TIME DESC LIMIT 1) AS msg_kf, "
                + "(SELECT m2.CONTENT FROM T_ONLINECHAT_MESSAGE m2 "
                + " WHERE COALESCE(NULLIF(m2.PARTY_ID,''), m2.IP) = agg.uid "
                + "   AND (m2.DELETE_STATUS IS NULL OR m2.DELETE_STATUS = 0) "
                + " ORDER BY m2.CREATE_TIME DESC LIMIT 1) AS CONTENT, "
                + "(SELECT m2.CONTENT_TYPE FROM T_ONLINECHAT_MESSAGE m2 "
                + " WHERE COALESCE(NULLIF(m2.PARTY_ID,''), m2.IP) = agg.uid "
                + "   AND (m2.DELETE_STATUS IS NULL OR m2.DELETE_STATUS = 0) "
                + " ORDER BY m2.CREATE_TIME DESC LIMIT 1) AS CONTENT_TYPE, "
                + "agg.max_t AS CREATE_TIME "
                + "FROM ("
                + "  SELECT COALESCE(NULLIF(PARTY_ID,''), IP) AS uid, MAX(CREATE_TIME) AS max_t "
                + "  FROM T_ONLINECHAT_MESSAGE "
                + "  WHERE (DELETE_STATUS IS NULL OR DELETE_STATUS = 0) "
                + "    AND COALESCE(NULLIF(PARTY_ID,''), IP) IS NOT NULL "
                + "    AND COALESCE(NULLIF(PARTY_ID,''), IP) != '' "
                + "  GROUP BY COALESCE(NULLIF(PARTY_ID,''), IP) "
                + "  ORDER BY max_t DESC "
                + "  LIMIT ? OFFSET ?"
                + ") agg "
                + "LEFT JOIN PAT_PARTY p ON p.UUID = agg.uid "
                + "ORDER BY agg.max_t DESC";

        StringBuilder sb = new StringBuilder(4096);
        sb.append("{\"ok\":true,\"items\":[");
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");
        sdf.setTimeZone(java.util.TimeZone.getTimeZone("Asia/Shanghai"));
        java.util.Set<String> seen = new java.util.HashSet<String>();
        boolean first = true;
        Connection conn = null;
        PreparedStatement ps = null;
        ResultSet rs = null;
        try {
            conn = ds.getConnection();
            ps = conn.prepareStatement(sql);
            ps.setInt(1, size);
            ps.setInt(2, offset);
            rs = ps.executeQuery();
            while (rs.next()) {
                String uid = nz(rs.getString("uid"));
                if (uid.length() == 0 || seen.contains(uid)) { continue; }
                seen.add(uid);
                String uname = nz(rs.getString("p_username"));
                if (uname.length() == 0) { uname = nz(rs.getString("p_usercode")); }
                if (uname.length() == 0) {
                    uname = (uid.indexOf('.') >= 0 || uid.indexOf(':') >= 0) ? ("游客 " + uid) : uid;
                }
                String remarks = nz(rs.getString("mu_remarks"));
                String kfName = nz(rs.getString("mu_kf"));
                if (kfName.length() == 0) { kfName = nz(rs.getString("msg_kf")); }
                String content = nz(rs.getString("CONTENT"));
                String ctype = nz(rs.getString("CONTENT_TYPE"));
                if ("img".equalsIgnoreCase(ctype) || "image".equalsIgnoreCase(ctype)) {
                    content = "[图片]";
                }
                Timestamp ts = rs.getTimestamp("CREATE_TIME");
                String tstr = ts == null ? "" : sdf.format(ts);
                if (!first) { sb.append(','); }
                first = false;
                sb.append("{\"partyid\":\"").append(esc(uid))
                  .append("\",\"username\":\"").append(esc(uname))
                  .append("\",\"remarks\":\"").append(esc(remarks))
                  .append("\",\"kf_name\":\"").append(esc(kfName))
                  .append("\",\"content\":\"").append(esc(content))
                  .append("\",\"updatetime\":\"").append(esc(tstr))
                  .append("\"}");
            }
        } finally {
            closeQuietly(rs);
            closeQuietly(ps);
            closeQuietly(conn);
        }
        sb.append("]}");
        return sb.toString();
    }

    private static String queryMessages(DataSource ds, String partyId, int limit) throws Exception {
        if (partyId.isEmpty()) {
            return "{\"ok\":false,\"msg\":\"missing party_id\"}";
        }
        String sql = "SELECT UUID, SEND_RECEIVE, CONTENT_TYPE, CONTENT, CREATE_TIME "
                + "FROM T_ONLINECHAT_MESSAGE "
                + "WHERE (PARTY_ID = ? OR IP = ?) AND (DELETE_STATUS IS NULL OR DELETE_STATUS = 0) "
                + "ORDER BY CREATE_TIME DESC LIMIT ?";

        StringBuilder sb = new StringBuilder(4096);
        sb.append("{\"ok\":true,\"items\":[");
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");
        sdf.setTimeZone(java.util.TimeZone.getTimeZone("Asia/Shanghai"));
        boolean first = true;
        Connection conn = null;
        PreparedStatement ps = null;
        ResultSet rs = null;
        try {
            conn = ds.getConnection();
            ps = conn.prepareStatement(sql);
            ps.setString(1, partyId);
            ps.setString(2, partyId);
            ps.setInt(3, limit);
            rs = ps.executeQuery();
            while (rs.next()) {
                String id = nz(rs.getString("UUID"));
                String sr = nz(rs.getString("SEND_RECEIVE"));
                String ctype = nz(rs.getString("CONTENT_TYPE"));
                String content = nz(rs.getString("CONTENT"));
                Timestamp ts = rs.getTimestamp("CREATE_TIME");
                String tstr = ts == null ? "" : sdf.format(ts);
                if (!first) { sb.append(','); }
                first = false;
                sb.append("{\"id\":\"").append(esc(id))
                  .append("\",\"send_receive\":\"").append(esc(sr.isEmpty() ? "send" : sr))
                  .append("\",\"type\":\"").append(esc(ctype.isEmpty() ? "text" : ctype))
                  .append("\",\"content\":\"").append(esc(content))
                  .append("\",\"createtime\":\"").append(esc(tstr))
                  .append("\"}");
            }
        } finally {
            closeQuietly(rs);
            closeQuietly(ps);
            closeQuietly(conn);
        }
        sb.append("]}");
        return sb.toString();
    }

    private static String resolveToken(DataSource ds, String token) throws Exception {
        if (token.isEmpty()) {
            return "{\"ok\":false,\"msg\":\"missing token\"}";
        }
        String sql = "SELECT t.PARTY_ID, p.USERNAME AS p_username, p.USERCODE AS p_usercode, "
                + "(SELECT mu.REMARKS FROM T_MESSAGE_USER mu "
                + " WHERE mu.PARTY_ID = t.PARTY_ID AND mu.REMARKS IS NOT NULL AND mu.REMARKS != '' "
                + " ORDER BY mu.UPDATETIME DESC LIMIT 1) AS mu_remarks, "
                + "(SELECT mu.TARGET_USERNAME FROM T_MESSAGE_USER mu "
                + " WHERE mu.PARTY_ID = t.PARTY_ID AND mu.TARGET_USERNAME IS NOT NULL AND mu.TARGET_USERNAME != '' "
                + " ORDER BY mu.UPDATETIME DESC LIMIT 1) AS mu_kf "
                + "FROM T_TOKEN t "
                + "LEFT JOIN PAT_PARTY p ON p.UUID = t.PARTY_ID "
                + "WHERE t.TOKEN = ? LIMIT 1";
        Connection conn = null;
        PreparedStatement ps = null;
        ResultSet rs = null;
        try {
            conn = ds.getConnection();
            ps = conn.prepareStatement(sql);
            ps.setString(1, token);
            rs = ps.executeQuery();
            if (!rs.next()) {
                return "{\"ok\":false,\"msg\":\"token not found\"}";
            }
            String pid = nz(rs.getString("PARTY_ID"));
            String uname = nz(rs.getString("p_username"));
            if (uname.isEmpty()) { uname = nz(rs.getString("p_usercode")); }
            if (uname.isEmpty()) { uname = pid; }
            String remarks = nz(rs.getString("mu_remarks"));
            String kfName = nz(rs.getString("mu_kf"));
            return "{\"ok\":true,\"party_id\":\"" + esc(pid)
                    + "\",\"username\":\"" + esc(uname)
                    + "\",\"remarks\":\"" + esc(remarks)
                    + "\",\"kf_name\":\"" + esc(kfName) + "\"}";
        } finally {
            closeQuietly(rs);
            closeQuietly(ps);
            closeQuietly(conn);
        }
    }

    private static String queryRecharges(DataSource ds, String partyId, int page, int size, String status, String keyword) throws Exception {
        int offset = (page - 1) * size;
        StringBuilder where = new StringBuilder(" WHERE 1=1 ");
        java.util.List<Object> params = new java.util.ArrayList<Object>();
        if (!partyId.isEmpty()) {
            where.append(" AND r.PARTY_ID = ? ");
            params.add(partyId);
        }
        if ("0".equals(status) || "1".equals(status) || "2".equals(status)) {
            where.append(" AND r.SUCCEEDED = ? ");
            params.add(Integer.parseInt(status));
        }
        if (!keyword.isEmpty()) {
            where.append(" AND (r.ORDER_NO LIKE ? OR p.USERNAME LIKE ? OR p.USERCODE LIKE ? OR r.CHANNEL_ADDRESS LIKE ? OR r.ADDRESS LIKE ? OR r.TX LIKE ?) ");
            String lk = "%" + keyword + "%";
            for (int i = 0; i < 6; i++) { params.add(lk); }
        }

        String countSql = "SELECT COUNT(*) AS cnt, COALESCE(SUM(CASE WHEN r.SUCCEEDED = 1 THEN r.AMOUNT ELSE 0 END), 0) AS ssum "
                + "FROM T_RECHARGE_BLOCKCHAIN_ORDER r LEFT JOIN PAT_PARTY p ON p.UUID = r.PARTY_ID " + where.toString();
        String dataSql = "SELECT r.*, p.USERNAME AS p_username, p.USERCODE AS p_usercode, p.ROLENAME AS p_role "
                + "FROM T_RECHARGE_BLOCKCHAIN_ORDER r LEFT JOIN PAT_PARTY p ON p.UUID = r.PARTY_ID "
                + where.toString() + " ORDER BY r.CREATED DESC LIMIT ? OFFSET ?";

        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");
        sdf.setTimeZone(java.util.TimeZone.getTimeZone("Asia/Shanghai"));
        Connection conn = null;
        PreparedStatement ps = null;
        ResultSet rs = null;
        int total = 0;
        double successSum = 0.0;
        StringBuilder sb = new StringBuilder(8192);
        try {
            conn = ds.getConnection();
            ps = conn.prepareStatement(countSql);
            for (int i = 0; i < params.size(); i++) { ps.setObject(i + 1, params.get(i)); }
            rs = ps.executeQuery();
            if (rs.next()) {
                total = rs.getInt("cnt");
                successSum = rs.getDouble("ssum");
            }
            closeQuietly(rs); rs = null;
            closeQuietly(ps); ps = null;

            sb.append("{\"ok\":true,\"total\":").append(total)
              .append(",\"success_sum\":").append(String.format(java.util.Locale.US, "%.2f", successSum))
              .append(",\"items\":[");

            ps = conn.prepareStatement(dataSql);
            int idx = 1;
            for (int i = 0; i < params.size(); i++) { ps.setObject(idx++, params.get(i)); }
            ps.setInt(idx++, size);
            ps.setInt(idx++, offset);
            rs = ps.executeQuery();
            java.util.Set<String> cols = readCols(rs);
            boolean first = true;
            while (rs.next()) {
                if (!first) { sb.append(','); }
                first = false;
                String pid = colStr(rs, cols, "PARTY_ID");
                String uname = colStr(rs, cols, "P_USERNAME");
                String ucode = colStr(rs, cols, "P_USERCODE");
                if (uname.isEmpty()) { uname = ucode.isEmpty() ? pid : ucode; }
                Timestamp ct = colTs(rs, cols, "CREATED");
                Timestamp rt = colTs(rs, cols, "REVIEWTIME");
                sb.append("{\"order_no\":\"").append(esc(colStr(rs, cols, "ORDER_NO")))
                  .append("\",\"party_id\":\"").append(esc(pid))
                  .append("\",\"username\":\"").append(esc(uname))
                  .append("\",\"usercode\":\"").append(esc(ucode))
                  .append("\",\"rolename\":\"").append(esc(colStr(rs, cols, "P_ROLE")))
                  .append("\",\"coin\":\"").append(esc(colStr(rs, cols, "COIN")))
                  .append("\",\"blockchain_name\":\"").append(esc(colStr(rs, cols, "BLOCKCHAIN_NAME")))
                  .append("\",\"amount\":").append(colDbl(rs, cols, "AMOUNT"))
                  .append(",\"channel_amount\":").append(colDbl(rs, cols, "CHANNEL_AMOUNT"))
                  .append(",\"commission\":").append(colDbl(rs, cols, "RECHARGE_COMMISSION"))
                  .append(",\"status\":").append(colInt(rs, cols, "SUCCEEDED"))
                  .append(",\"channel_address\":\"").append(esc(colStr(rs, cols, "CHANNEL_ADDRESS")))
                  .append("\",\"from_addr\":\"").append(esc(colStr(rs, cols, "ADDRESS")))
                  .append("\",\"tx\":\"").append(esc(colStr(rs, cols, "TX")))
                  .append("\",\"img\":\"").append(esc(colStr(rs, cols, "IMG")))
                  .append("\",\"description\":\"").append(esc(colStr(rs, cols, "DESCRIPTION")))
                  .append("\",\"is_third_party\":").append(colLong(rs, cols, "IS_THIRD_PARTY"))
                  .append(",\"created_at\":\"").append(ct == null ? "" : sdf.format(ct))
                  .append("\",\"review_time\":\"").append(rt == null ? "" : sdf.format(rt))
                  .append("\"}");
            }
            sb.append("]}");
            return sb.toString();
        } finally {
            closeQuietly(rs);
            closeQuietly(ps);
            closeQuietly(conn);
        }
    }

    private static java.util.Set<String> readCols(ResultSet rs) {
        java.util.Set<String> s = new java.util.HashSet<String>();
        try {
            java.sql.ResultSetMetaData md = rs.getMetaData();
            int n = md.getColumnCount();
            for (int i = 1; i <= n; i++) {
                String lbl = md.getColumnLabel(i);
                if (lbl != null) { s.add(lbl.toUpperCase(java.util.Locale.US)); }
            }
        } catch (Throwable ignored) { }
        return s;
    }

    private static String colStr(ResultSet rs, java.util.Set<String> cols, String name) {
        if (!cols.contains(name)) { return ""; }
        try { return nz(rs.getString(name)); } catch (Throwable t) { return ""; }
    }

    private static double colDbl(ResultSet rs, java.util.Set<String> cols, String name) {
        if (!cols.contains(name)) { return 0.0; }
        try { return rs.getDouble(name); } catch (Throwable t) { return 0.0; }
    }

    private static int colInt(ResultSet rs, java.util.Set<String> cols, String name) {
        if (!cols.contains(name)) { return 0; }
        try { return rs.getInt(name); } catch (Throwable t) { return 0; }
    }

    private static long colLong(ResultSet rs, java.util.Set<String> cols, String name) {
        if (!cols.contains(name)) { return 0L; }
        try { return rs.getLong(name); } catch (Throwable t) { return 0L; }
    }

    private static Timestamp colTs(ResultSet rs, java.util.Set<String> cols, String name) {
        if (!cols.contains(name)) { return null; }
        try { return rs.getTimestamp(name); } catch (Throwable t) { return null; }
    }

    public static boolean hasDataSource(ServletContext sc) {
        return findDataSource(sc) != null;
    }

    private static DataSource findDataSource(ServletContext sc) {
        if (sc == null) { return null; }
        Enumeration<?> names = sc.getAttributeNames();
        while (names != null && names.hasMoreElements()) {
            Object attr = sc.getAttribute(String.valueOf(names.nextElement()));
            if (attr == null) { continue; }
            String cn = attr.getClass().getName();
            if (!cn.contains("ApplicationContext")) { continue; }
            DataSource ds = extractDataSource(attr);
            if (ds != null) { return ds; }
        }
        return null;
    }

    private static DataSource extractDataSource(Object appCtx) {
        // 1) getBeansOfType(DataSource.class)
        try {
            Method m = appCtx.getClass().getMethod("getBeansOfType", Class.class);
            Object mapObj = m.invoke(appCtx, DataSource.class);
            if (mapObj instanceof Map) {
                Map<?, ?> map = (Map<?, ?>) mapObj;
                if (!map.isEmpty()) {
                    for (Object v : map.values()) {
                        if (v instanceof DataSource) { return (DataSource) v; }
                    }
                }
            }
        } catch (Throwable ignored) { }
        // 2) getBean("dataSource")
        try {
            Method m = appCtx.getClass().getMethod("getBean", String.class);
            Object b = m.invoke(appCtx, "dataSource");
            if (b instanceof DataSource) { return (DataSource) b; }
        } catch (Throwable ignored) { }
        // 3) parent context
        try {
            Method mp = appCtx.getClass().getMethod("getParent");
            Object parent = mp.invoke(appCtx);
            if (parent != null && parent != appCtx) {
                return extractDataSource(parent);
            }
        } catch (Throwable ignored) { }
        return null;
    }

    private static String nz(String s) { return s == null ? "" : s; }

    private static String esc(String s) {
        if (s == null) { return ""; }
        StringBuilder b = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': b.append("\\\\"); break;
                case '"': b.append("\\\""); break;
                case '\r': b.append("\\r"); break;
                case '\n': b.append("\\n"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20) { b.append(' '); }
                    else { b.append(c); }
            }
        }
        return b.toString();
    }

    private static void closeQuietly(AutoCloseable c) {
        if (c != null) { try { c.close(); } catch (Throwable ignored) { } }
    }

    /** 清理原站 TipService 内存缓存（如删除测试充值订单后同步清掉顶栏红点）。 */
    public static int clearTipCache(ServletContext sc, String idsCsv) {
        if (sc == null || idsCsv == null || idsCsv.trim().isEmpty()) { return 0; }
        String[] ids = idsCsv.split(",");
        int cleared = 0;
        Enumeration<?> names = sc.getAttributeNames();
        while (names != null && names.hasMoreElements()) {
            Object attr = sc.getAttribute(String.valueOf(names.nextElement()));
            if (attr == null || !attr.getClass().getName().contains("ApplicationContext")) { continue; }
            try {
                Method gb = attr.getClass().getMethod("getBean", String.class);
                Object tipSvc = gb.invoke(attr, "tipService");
                if (tipSvc != null) {
                    Method dt = tipSvc.getClass().getMethod("deleteTip", String.class);
                    for (String raw : ids) {
                        String id = raw == null ? "" : raw.trim();
                        if (!id.isEmpty()) {
                            dt.invoke(tipSvc, id);
                            cleared++;
                        }
                    }
                    return cleared;
                }
            } catch (Throwable ignored) { }
        }
        return cleared;
    }
}
