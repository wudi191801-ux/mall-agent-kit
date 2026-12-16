package kfh;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.instrument.Instrumentation;
import java.lang.management.ManagementFactory;
import java.lang.reflect.Method;
import java.net.URL;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import javax.management.MBeanServer;
import javax.management.ObjectName;

/**
 * KF-Hub 商城客服分流 —— JVM 侧注入器（适配 Tomcat 7/8/8.5/9 · javax.servlet · JDK 8+）。
 *
 * 三种用法：
 *   A. 零预填自动握手热挂（推荐，总控平常不用提前建站，安装时外部传参校验，不停机）：
 *        java -jar kfh-agent.jar <pid> "hub=https://接收域名;key=校验码;api=https://目标商城;admin=https://目标后台;site=shop01;name=主商城"
 *   B. 启动参数挂载（重启一次后长期生效，同样支持 key= 自动握手）：
 *        CATALINA_OPTS="$CATALINA_OPTS -javaagent:/opt/kfh/kfh-agent.jar=hub=https://接收域名;key=校验码;api=https://目标商城"
 *   C. 传统直连热挂 / 一键摘除（向下兼容）：
 *        java -jar kfh-agent.jar <pid> "host=CHAT_HOST;site=shop01;secret=SHARED_KEY;bypassHost=ORIGIN_HOST"
 *        java -jar kfh-agent.jar <pid> "act=del"
 */
public class KfhAgent {

    private static final String VALVE_CLASS = "kfh.KfhValve";

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.out.println("usage (自动握手推荐):");
            System.out.println("  java -jar kfh-agent.jar <pid> \"hub=https://接收域名;key=校验码;api=https://目标商城;admin=https://目标后台;site=shop01;name=主商城\"");
            System.out.println("usage (传统直连 / 摘除):");
            System.out.println("  java -jar kfh-agent.jar <pid> \"host=CHAT_HOST;site=shop01;secret=SHARED_KEY\"");
            System.out.println("  java -jar kfh-agent.jar <pid> \"act=del\"");
            return;
        }
        String pid = args[0].trim();
        String opts = args[1];
        Map<String, String> o = parse(opts);
        boolean del = "del".equalsIgnoreCase(o.get("act")) || "remove".equalsIgnoreCase(o.get("act"));

        // 若外部传了 key=，先在 attach 前向总控做握手校验：校验失败绝不触碰目标 JVM
        if (!del && hasText(o.get("key"))) {
            String hub = firstNonEmpty(o.get("hub"), o.get("host"));
            boolean insecure = "1".equals(o.get("insecure"));
            if (!hasText(o.get("adapter"))) { o.put("adapter", "dm_onlinechat"); }
            KfhEnroll.Result er = KfhEnroll.register(hub, o, insecure);
            if (!er.ok) {
                System.err.println("[kfh] ENROLL_FAIL code=" + er.code + " msg=" + er.msg);
                System.exit(1);
                return;
            }
            System.out.println("[kfh] ENROLL_OK site_id=" + er.siteId + " secret=" + mask(er.secret));
            o.put("hub", hub);
            o.put("host", hub);
            o.put("site", er.siteId);
            if (hasText(er.secret)) { o.put("secret", er.secret); }
            o.remove("key"); // 已完成注册，传给目标 JVM 时不再重复注册
            opts = formatOpts(o);
        }

        String self = selfJar();
        Class<?> vmClass = Class.forName("com.sun.tools.attach.VirtualMachine");
        Object vm = vmClass.getMethod("attach", String.class).invoke(null, pid);
        try {
            Method load = vmClass.getMethod("loadAgent", String.class, String.class);
            load.invoke(vm, self, opts);
            System.out.println("[kfh] INSTALL_OK pid=" + pid + " site=" + (o.get("site") == null ? "-" : o.get("site")) + " jar=" + self);
        } finally {
            try { vmClass.getMethod("detach").invoke(vm); } catch (Throwable ignored) { }
        }

        if (!del) {
            String hub = firstNonEmpty(o.get("hub"), o.get("host"));
            boolean insecure = "1".equals(o.get("insecure"));
            String hb = KfhPushWorker.probeHeartbeat(hub, o.get("site"), o.get("secret"), insecure, "kfh-agent");
            boolean pass = hb.startsWith("OK");
            System.out.println("[kfh] === SELF-CHECK ===");
            System.out.println("[kfh] ATTACH=OK pid=" + pid + " site=" + (o.get("site") == null ? "-" : o.get("site")));
            System.out.println("[kfh] REVERSE_HEARTBEAT=" + hb);
            System.out.println("[kfh] VERIFY_RESULT=" + (pass ? "PASS" : "WARN") + " (agent=kfh-agent v2.2)");
        }
    }

    public static void premain(final String opts, Instrumentation inst) {
        System.out.println("[kfh] premain loaded, waiting for Tomcat contexts...");
        Thread t = new Thread(new Runnable() {
            public void run() {
                String effective = opts;
                Map<String, String> o = parse(effective);
                if (hasText(o.get("key"))) {
                    String hub = firstNonEmpty(o.get("hub"), o.get("host"));
                    boolean insecure = "1".equals(o.get("insecure"));
                    if (!hasText(o.get("adapter"))) { o.put("adapter", "dm_onlinechat"); }
                    KfhEnroll.Result er = KfhEnroll.register(hub, o, insecure);
                    if (!er.ok) {
                        System.out.println("[kfh] premain ENROLL_FAIL code=" + er.code + " msg=" + er.msg + " (abort install)");
                        return;
                    }
                    System.out.println("[kfh] premain ENROLL_OK site_id=" + er.siteId + " secret=" + mask(er.secret));
                    o.put("hub", hub);
                    o.put("host", hub);
                    o.put("site", er.siteId);
                    if (hasText(er.secret)) { o.put("secret", er.secret); }
                    o.remove("key");
                    effective = formatOpts(o);
                }
                // 持续扫描 90 秒（每 3 秒一次），确保慢启动的 /wap、/admin 等多 Context 全部挂载到位
                int lastCount = 0;
                int stableTicks = 0;
                for (int i = 0; i < 30; i++) {
                    try {
                        int n = doAttachContexts(effective, true, true);
                        if (n > 0) {
                            if (n == lastCount) {
                                stableTicks++;
                                if (stableTicks >= 4) {
                                    System.out.println("[kfh] premain install ok, contexts=" + n);
                                    return;
                                }
                            } else {
                                lastCount = n;
                                stableTicks = 0;
                            }
                        }
                    } catch (Throwable ignored) { }
                    try { Thread.sleep(3000L); } catch (InterruptedException e) { return; }
                }
                System.out.println("[kfh] premain scan finished, contexts=" + lastCount);
            }
        }, "kfh-dm-boot");
        t.setDaemon(true);
        t.start();
    }

    public static void agentmain(String opts, Instrumentation inst) {
        try {
            Map<String, String> o = parse(opts);
            boolean del = "del".equalsIgnoreCase(o.get("act")) || "remove".equalsIgnoreCase(o.get("act"));
            if (!del && hasText(o.get("key"))) {
                String hub = firstNonEmpty(o.get("hub"), o.get("host"));
                boolean insecure = "1".equals(o.get("insecure"));
                if (!hasText(o.get("adapter"))) { o.put("adapter", "dm_onlinechat"); }
                KfhEnroll.Result er = KfhEnroll.register(hub, o, insecure);
                if (!er.ok) {
                    System.out.println("[kfh] agentmain ENROLL_FAIL code=" + er.code + " msg=" + er.msg + " (abort install)");
                    return;
                }
                System.out.println("[kfh] agentmain ENROLL_OK site_id=" + er.siteId + " secret=" + mask(er.secret));
                o.put("hub", hub);
                o.put("host", hub);
                o.put("site", er.siteId);
                if (hasText(er.secret)) { o.put("secret", er.secret); }
                o.remove("key");
                opts = formatOpts(o);
            }
            doAttachContexts(opts, false);
        } catch (Throwable t) {
            t.printStackTrace();
        }
    }

    private static int doAttachContexts(String opts, boolean quiet) throws Exception {
        return doAttachContexts(opts, quiet, false);
    }

    private static int doAttachContexts(String opts, boolean quiet, boolean skipIfInstalled) throws Exception {
        Map<String, String> o = parse(opts);
        boolean del = "del".equalsIgnoreCase(o.get("act")) || "remove".equalsIgnoreCase(o.get("act"));
        String only = o.get("ctx"); // 可选：只装某个 context，如 /wap
        String self = selfJar();
        if (!quiet) {
            System.out.println("[kfh] agentmain start opts=" + redactOpts(opts) + " jar=" + self);
        }

        MBeanServer mbs = ManagementFactory.getPlatformMBeanServer();
        Set<ObjectName> hosts = mbs.queryNames(new ObjectName("Catalina:type=Host,*"), null);
        if (hosts.isEmpty()) {
            hosts = mbs.queryNames(new ObjectName("Tomcat:type=Host,*"), null);
        }
        int hit = 0;
        for (ObjectName hn : hosts) {
            Object host = mbs.getAttribute(hn, "managedResource");
            Object[] children = (Object[]) host.getClass().getMethod("findChildren").invoke(host);
            for (int i = 0; i < children.length; i++) {
                Object child = children[i];
                if (child == null || !"org.apache.catalina.core.StandardContext"
                        .equals(child.getClass().getName())) { continue; }
                String cpath = String.valueOf(child.getClass().getMethod("getPath").invoke(child));
                if (only != null && only.length() > 0 && !only.equals(cpath)) { continue; }
                try {
                    install(child, self, opts, del, skipIfInstalled);
                    hit++;
                    if (!skipIfInstalled) {
                        System.out.println("[kfh] " + (del ? "removed " : "installed ") + "ctx=" + (cpath.isEmpty() ? "/" : cpath));
                    }
                } catch (Throwable t) {
                    System.out.println("[kfh] ctx " + cpath + " 处理失败: " + t);
                    t.printStackTrace(System.out);
                }
            }
        }
        if (!quiet) {
            System.out.println("[kfh] agentmain done, contexts=" + hit + " act=" + (del ? "del" : "add"));
        }
        return hit;
    }

    private static void install(Object ctx, String jarPath, String opts, boolean del, boolean skipIfInstalled) throws Exception {
        ClassLoader parent = ctx.getClass().getClassLoader();
        if (parent == null) { parent = ClassLoader.getSystemClassLoader(); }
        Class<?> valveType = Class.forName("org.apache.catalina.Valve", true, parent);
        Object pipeline = ctx.getClass().getMethod("getPipeline").invoke(ctx);
        Object[] valves = (Object[]) pipeline.getClass().getMethod("getValves").invoke(pipeline);

        for (int i = 0; i < valves.length; i++) {
            if (VALVE_CLASS.equals(valves[i].getClass().getName())) {
                if (skipIfInstalled && !del) { return; }
                try { valves[i].getClass().getMethod("stopWorker").invoke(valves[i]); } catch (Throwable ignored) { }
                pipeline.getClass().getMethod("removeValve", valveType).invoke(pipeline, valves[i]);
            }
        }
        if (del) { return; }

        JarLoader ucl = new JarLoader(new File(jarPath), parent);
        Class<?> vc = Class.forName(VALVE_CLASS, true, ucl);
        Object valve = vc.getConstructor(String.class).newInstance(opts);
        pipeline.getClass().getMethod("addValve", valveType).invoke(pipeline, valve);
        try {
            Object sc = ctx.getClass().getMethod("getServletContext").invoke(ctx);
            if (sc != null) {
                Class<?> scType = Class.forName("javax.servlet.ServletContext", true, parent);
                vc.getMethod("bindContext", scType).invoke(valve, sc);
            }
        } catch (Throwable ignored) { }
    }

    /** 子优先：kfh.* 一律从本 jar 重新定义，父加载器只用来解析 catalina / servlet / JDK 类型。 */
    static final class JarLoader extends ClassLoader {
        private final JarFile jar;

        JarLoader(File f, ClassLoader parent) throws IOException {
            super(parent);
            this.jar = new JarFile(f);
        }

        protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
            if (!name.startsWith("kfh.")) { return super.loadClass(name, resolve); }
            synchronized (getClassLoadingLock(name)) {
                Class<?> c = findLoadedClass(name);
                if (c == null) {
                    JarEntry e = jar.getJarEntry(name.replace('.', '/') + ".class");
                    if (e == null) { return super.loadClass(name, resolve); }
                    InputStream in = null;
                    try {
                        in = jar.getInputStream(e);
                        java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream(8192);
                        byte[] buf = new byte[8192];
                        int n;
                        while ((n = in.read(buf)) > 0) { bos.write(buf, 0, n); }
                        byte[] b = bos.toByteArray();
                        c = defineClass(name, b, 0, b.length);
                    } catch (IOException ioe) {
                        throw new ClassNotFoundException(name, ioe);
                    } finally {
                        if (in != null) { try { in.close(); } catch (Throwable ignored) { } }
                    }
                }
                if (resolve) { resolveClass(c); }
                return c;
            }
        }
    }

    private static boolean hasText(String s) {
        return s != null && !s.trim().isEmpty();
    }

    private static String firstNonEmpty(String a, String b) {
        return hasText(a) ? a.trim() : (hasText(b) ? b.trim() : "");
    }

    private static String mask(String s) {
        if (!hasText(s)) { return "(none)"; }
        String t = s.trim();
        return t.length() <= 6 ? "***" : (t.substring(0, 4) + "***" + t.substring(t.length() - 2));
    }

    private static String formatOpts(Map<String, String> m) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : m.entrySet()) {
            if (sb.length() > 0) { sb.append(';'); }
            sb.append(e.getKey()).append('=').append(e.getValue());
        }
        return sb.toString();
    }

    private static String redactOpts(String opts) {
        Map<String, String> m = parse(opts);
        if (m.containsKey("secret")) { m.put("secret", mask(m.get("secret"))); }
        if (m.containsKey("key")) { m.put("key", "***"); }
        return formatOpts(m);
    }

    private static String selfJar() {
        try {
            URL u = KfhAgent.class.getProtectionDomain().getCodeSource().getLocation();
            return new File(u.toURI()).getAbsolutePath();
        } catch (Throwable t) {
            return "kfh-agent.jar";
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
}
