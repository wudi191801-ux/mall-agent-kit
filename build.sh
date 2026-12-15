#!/usr/bin/env bash
# 编译 USDT 商城被控端 JAR（Linux / macOS，JDK 8+）
#   bash build.sh                       # 优先使用自带 _libs，找不到再读 $CATALINA_HOME/lib
#   bash build.sh /path/to/tomcat/lib   # 显式指定目标机 Tomcat lib 目录
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
if [ -n "${1:-}" ]; then
  LIB="$1"
elif [ -d "$HERE/_libs" ]; then
  LIB="$HERE/_libs"
else
  LIB="${CATALINA_HOME:-/opt/tomcat}/lib"
fi
OUT="$HERE/build"
rm -rf "$OUT/classes"
mkdir -p "$OUT/classes"

CP=""
for j in servlet-api.jar catalina.jar coyote.jar tomcat-util.jar tomcat-api.jar tomcat-util-scan.jar; do
  [ -f "$LIB/$j" ] && CP="$CP:$LIB/$j"
done
CP="${CP#:}"
[ -n "$CP" ] || { echo "找不到 $LIB 下的 tomcat jar，请传参指定 lib 目录"; exit 1; }

javac -nowarn -encoding UTF-8 -source 8 -target 8 -cp "$CP" -d "$OUT/classes" "$HERE"/src/kfh/*.java

cat > "$OUT/MANIFEST.MF" <<'EOF'
Manifest-Version: 1.0
Main-Class: kfh.KfhAgent
Premain-Class: kfh.KfhAgent
Agent-Class: kfh.KfhAgent
Can-Redefine-Classes: false
Can-Retransform-Classes: false

EOF

( cd "$OUT/classes" && jar cfm "$OUT/kfh-agent.jar" "$OUT/MANIFEST.MF" . )
echo "OK -> $OUT/kfh-agent.jar"
