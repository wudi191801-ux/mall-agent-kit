# 编译 KF-Hub 注入件（Windows / 本地）
#   .\build.ps1                       # 用 .\_libs 里的 servlet-api + catalina/coyote/util
#   .\build.ps1 -LibDir D:\tomcat\lib # 用目标机 Tomcat 自带的 jar
param(
    [string]$LibDir = (Join-Path $PSScriptRoot '_libs'),
    [string]$OutDir = (Join-Path $PSScriptRoot 'build')
)
$ErrorActionPreference = 'Stop'
$javac = (Get-Command javac).Source
$jar = (Get-Command jar).Source

$libs = @()
foreach ($n in @('servlet-api.jar','catalina.jar','coyote.jar','tomcat-util.jar','tomcat-api.jar','tomcat-util-scan.jar')) {
    $p = Join-Path $LibDir $n
    if (Test-Path $p) { $libs += $p }
}
if (-not ($libs | Where-Object { $_ -like '*servlet-api.jar' })) { throw "缺少 servlet-api.jar，请用 -LibDir 指向 Tomcat 的 lib 目录" }

$classes = Join-Path $OutDir 'classes'
if (Test-Path $classes) { Remove-Item -Recurse -Force $classes }
New-Item -ItemType Directory -Force -Path $classes | Out-Null

$cp = $libs -join ';'
$src = Get-ChildItem (Join-Path $PSScriptRoot 'src\kfh\*.java') | ForEach-Object { $_.FullName }
& $javac -nowarn -encoding UTF-8 -source 8 -target 8 -cp $cp -d $classes $src
if ($LASTEXITCODE -ne 0) { throw "javac 失败" }

$mf = Join-Path $OutDir 'MANIFEST.MF'
@"
Manifest-Version: 1.0
Main-Class: kfh.KfhAgent
Premain-Class: kfh.KfhAgent
Agent-Class: kfh.KfhAgent
Can-Redefine-Classes: false
Can-Retransform-Classes: false

"@ | Set-Content -Path $mf -Encoding ASCII

$outJar = Join-Path $OutDir 'kfh-agent.jar'
if (Test-Path $outJar) {
    try { Remove-Item -Force $outJar }
    catch { $outJar = Join-Path $OutDir ("kfh-agent-" + (Get-Date -Format 'HHmmss') + ".jar") }  # 已被目标 JVM 占用时换名
}
& $jar cfm $outJar $mf -C $classes .
if ($LASTEXITCODE -ne 0) { throw "jar 打包失败" }

Write-Host "OK -> $outJar"
& $jar tf $outJar
