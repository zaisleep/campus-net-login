# 校园网自动登录器打包脚本
# 依赖：Python 3.12+ / PyInstaller（pip install pyinstaller）
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$build = Join-Path $env:TEMP "build_campus_login"
Get-Process -Name 登录器 -ErrorAction SilentlyContinue | Stop-Process -Force
python -m PyInstaller --onefile --noconsole --clean --noconfirm `
    --name 登录器 --icon "$root\icon\campus_icon.ico" `
    --add-data "$root\icon\campus_icon.ico;." `
    --distpath $build --workpath "$build\work" --specpath $build `
    "$root\登录器.py"
Copy-Item "$build\登录器.exe" "$root\登录器.exe" -Force
Write-Host "完成: $root\登录器.exe"
