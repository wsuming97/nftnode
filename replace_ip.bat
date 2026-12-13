@echo off
setlocal EnableExtensions
chcp 65001 >nul
title v2rayN 节点 IP 安全精确替换脚本

echo ============================================================
echo  v2rayN 节点 IP 安全精确替换工具
echo ============================================================

set "NO_PAUSE=0"
if /I "%~3"=="--no-pause" set "NO_PAUSE=1"

:: 1. 检查 v2rayN 是否在运行
tasklist /FI "IMAGENAME eq v2rayN.exe" 2>NUL | find /I "v2rayN.exe" >NUL
if "%ERRORLEVEL%"=="0" (
    echo [错误] 检测到 v2rayN 正在运行！
    echo 请先在任务栏右下角托盘图标上【右键 -^> 退出】v2rayN。
    echo.
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)

:: 2. 获取参数或提示输入（通过环境变量传递给 Python，严禁拼接进脚本代码）
set "NFT_OLD_IP=%~1"
set "NFT_NEW_IP=%~2"

if "%NFT_OLD_IP%"=="" (
    set /p "NFT_OLD_IP=请输入【旧 IP/域名】: "
)
if "%NFT_NEW_IP%"=="" (
    set /p "NFT_NEW_IP=请输入【新 IP/域名】: "
)

if "%NFT_OLD_IP%"=="" (
    echo [错误] 旧 IP 不能为空！
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)
if "%NFT_NEW_IP%"=="" (
    echo [错误] 新 IP 不能为空！
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)

:: 3. 查找 guiNDB.db 数据库文件
set "NFT_DB_FILE="
if exist "guiNDB.db" set "NFT_DB_FILE=guiNDB.db"
if exist "guiConfigs\guiNDB.db" set "NFT_DB_FILE=guiConfigs\guiNDB.db"

if "%NFT_DB_FILE%"=="" (
    echo [错误] 未找到 guiNDB.db 数据库！
    echo 请确保在 v2rayN 根目录下运行本脚本。
    echo.
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)

:: 4. 定位同目录安全替换脚本 replace_ip.py
set "PY_SCRIPT=%~dp0replace_ip.py"
if not exist "%PY_SCRIPT%" (
    echo [错误] 缺少配套脚本: %PY_SCRIPT%
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)

:: 5. 检查 Python 运行时（严禁回退到 UTF-8 二进制文本替换，避免损坏 SQLite 数据库）
set "PY_CMD="
where python >NUL 2>&1 && set "PY_CMD=python"
if "%PY_CMD%"=="" (
    where py >NUL 2>&1 && set "PY_CMD=py -3"
)

if "%PY_CMD%"=="" (
    echo [错误] 未检测到 Python 3！
    echo 为防止破坏 SQLite 二进制数据库结构，本工具禁止无驱动文本替换。
    echo 请先安装 Python 3: https://www.python.org/downloads/ 后重试。
    echo.
    if "%NO_PAUSE%"=="0" pause
    exit /b 1
)

echo [信息] 目标数据库: %NFT_DB_FILE%
echo [信息] 正在执行 SQLite 参数化精确替换与完整性校验 ...
echo.

%PY_CMD% "%PY_SCRIPT%"
set "RC=%ERRORLEVEL%"

echo.
if not "%RC%"=="0" (
    echo ============================================================
    echo  [失败] 替换未完成（如已修改则已自动回滚），退出码: %RC%
    echo ============================================================
    if "%NO_PAUSE%"=="0" pause
    exit /b %RC%
)

echo ============================================================
echo  替换完成！请重新打开 v2rayN 检查节点列表。
echo ============================================================
if "%NO_PAUSE%"=="0" pause
exit /b 0
