package kfh;

import java.lang.reflect.Method;
import java.math.BigDecimal;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.servlet.ServletContext;

/**
 * JVM 内直接上分处理器（高兼容性纯反射，自动适配不同编译版的 String/Serializable、double/Double/BigDecimal 签名）。
 *
 * 仅在请求命中 /api/_kfh_credit.action 且通过 X-Kfh-Pass 共享密钥校验后执行：
 *   1) 从 Spring WebApplicationContext 获取 tokenService / walletService / moneyLogService
 *   2) 根据 token 或 party_id 定位目标用户
 *   3) 调用 walletService.update(partyId, amount) —— 同时更新 MySQL T_WALLET 与 Redis WALLET_PARTY_ID 缓存
 *   4) 调用 moneyLogService.save(moneyLog) —— 写入资金账变流水
 */
public final class KfhCreditHandler {

    private static final String WAC_ATTR = "org.springframework.web.context.WebApplicationContext.ROOT";

    public static byte[] handle(ServletContext sc, String bodyStr) {
        try {
            if (sc == null) {
                return jsonErr("ServletContext is null");
            }
            Object wac = sc.getAttribute(WAC_ATTR);
            if (wac == null) {
                return jsonErr("Spring WebApplicationContext not found in this context");
            }

            Map<String, String> params = parseForm(bodyStr);
            String token = str(params.get("token"));
            String partyId = str(params.get("party_id"));
            String orderNo = str(params.get("order_no"));
            String amountStr = str(params.get("amount"));
            String remark = str(params.get("remark"));

            double amount;
            try {
                amount = Double.parseDouble(amountStr);
            } catch (Exception e) {
                return jsonErr("Invalid amount: " + amountStr);
            }
            if (amount <= 0) {
                return jsonErr("Amount must be > 0");
            }

            Method getBean = wac.getClass().getMethod("getBean", String.class);

            if (partyId.isEmpty() && !token.isEmpty()) {
                Object tokenService = getBean.invoke(wac, "tokenService");
                if (tokenService != null) {
                    Object pidObj = invokeFlex(tokenService, "cacheGet", token);
                    if (pidObj != null) {
                        partyId = String.valueOf(pidObj).trim();
                    }
                }
            }
            if (partyId.isEmpty()) {
                return jsonErr("Cannot resolve party_id from token or parameters");
            }

            Object walletService = getBean.invoke(wac, "walletService");
            if (walletService == null) {
                return jsonErr("walletService bean not found");
            }

            Object wallet = invokeFlex(walletService, "saveWalletByPartyId", partyId);
            double amountBefore = 0.0;
            if (wallet != null) {
                Object m = invokeFlex(wallet, "getMoney");
                if (m instanceof Number) {
                    amountBefore = ((Number) m).doubleValue();
                }
            }

            // 更新 MySQL T_WALLET + 刷新 Redis WALLET_PARTY_ID 缓存
            invokeFlex(walletService, "update", partyId, Double.valueOf(amount));

            // 写入资金账变流水 T_MONEY_LOG
            try {
                Object moneyLogService = getBean.invoke(wac, "moneyLogService");
                if (moneyLogService != null) {
                    ClassLoader cl = wac.getClass().getClassLoader();
                    Class<?> mlCls = Class.forName("project.log.MoneyLog", true, cl);
                    Object ml = mlCls.getConstructor().newInstance();
                    invokeFlex(ml, "setCategory", "coin");
                    invokeFlex(ml, "setAmount_before", Double.valueOf(amountBefore));
                    invokeFlex(ml, "setAmount", Double.valueOf(amount));
                    invokeFlex(ml, "setAmount_after", Double.valueOf(amountBefore + amount));
                    String logText = "充值订单[" + (orderNo.isEmpty() ? "KFH" : orderNo) + "]"
                            + (remark.isEmpty() ? "" : " " + remark);
                    invokeFlex(ml, "setLog", logText);
                    invokeFlex(ml, "setPartyId", partyId);
                    invokeFlex(ml, "setWallettype", "USDT");
                    invokeFlex(ml, "setContent_type", "recharge");
                    invokeFlex(ml, "setCreateTime", new Date());
                    invokeFlex(moneyLogService, "save", ml);
                }
            } catch (Throwable ignored) {
                // MoneyLog 写入失败不影响已完成的钱包上分
            }

            String out = "{\"code\":\"0\",\"ok\":true,\"party_id\":\"" + esc(partyId)
                    + "\",\"amount_before\":" + amountBefore
                    + ",\"amount_after\":" + (amountBefore + amount) + "}";
            return out.getBytes(StandardCharsets.UTF_8);
        } catch (Throwable t) {
            Throwable root = t.getCause() != null ? t.getCause() : t;
            return jsonErr(root.getClass().getSimpleName() + ": " + String.valueOf(root.getMessage()));
        }
    }

    /**
     * 高兼容性反射调用：按方法名与参数个数匹配，自动适配 String/Serializable/Object
     * 以及 double/Double/BigDecimal 等数值类型差异。
     */
    private static Object invokeFlex(Object target, String name, Object... args) throws Exception {
        Method[] methods = target.getClass().getMethods();
        Method best = null;
        Object[] convertedArgs = null;
        for (int i = 0; i < methods.length; i++) {
            Method m = methods[i];
            if (!m.getName().equals(name)) continue;
            Class<?>[] pts = m.getParameterTypes();
            if (pts.length != args.length) continue;
            Object[] cand = convertArgs(pts, args);
            if (cand != null) {
                best = m;
                convertedArgs = cand;
                // 精确类型优先（例如 String.class 优先于 Object.class）
                if (args.length == 0 || (args[0] != null && pts[0] == args[0].getClass())) {
                    break;
                }
            }
        }
        if (best == null) {
            throw new NoSuchMethodException(target.getClass().getName() + "." + name + "(args=" + args.length + ")");
        }
        return best.invoke(target, convertedArgs);
    }

    private static Object[] convertArgs(Class<?>[] pts, Object[] args) {
        Object[] out = new Object[args.length];
        for (int i = 0; i < args.length; i++) {
            Object a = args[i];
            Class<?> p = pts[i];
            if (a == null) {
                if (p.isPrimitive()) return null;
                out[i] = null;
            } else if (p.isAssignableFrom(a.getClass())) {
                out[i] = a;
            } else if ((p == double.class || p == Double.class) && a instanceof Number) {
                out[i] = Double.valueOf(((Number) a).doubleValue());
            } else if (p == BigDecimal.class && a instanceof Number) {
                out[i] = BigDecimal.valueOf(((Number) a).doubleValue());
            } else if ((p == int.class || p == Integer.class) && a instanceof Number) {
                out[i] = Integer.valueOf(((Number) a).intValue());
            } else if (p == String.class) {
                out[i] = String.valueOf(a);
            } else {
                return null;
            }
        }
        return out;
    }

    private static Map<String, String> parseForm(String body) {
        Map<String, String> m = new LinkedHashMap<String, String>();
        if (body == null || body.isEmpty()) {
            return m;
        }
        String[] pairs = body.split("&");
        for (int i = 0; i < pairs.length; i++) {
            String p = pairs[i];
            int idx = p.indexOf('=');
            if (idx <= 0) continue;
            try {
                String k = URLDecoder.decode(p.substring(0, idx), "UTF-8");
                String v = URLDecoder.decode(p.substring(idx + 1), "UTF-8");
                m.put(k, v);
            } catch (Exception ignored) { }
        }
        return m;
    }

    private static String str(String s) {
        return s == null ? "" : s.trim();
    }

    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static byte[] jsonErr(String msg) {
        return ("{\"code\":\"1\",\"ok\":false,\"msg\":\"" + esc(msg) + "\"}").getBytes(StandardCharsets.UTF_8);
    }
}
