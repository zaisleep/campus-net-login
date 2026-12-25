# 校园网自动登录器打包脚本
# 依赖：Python 3.12+ / PyInstaller（pip install pyinstaller）
# 可用环境变量 CAMPUS_PYTHON 指定解释器路径（默认用 PATH 里的 python）
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$build = Join-Path $env:TEMP "build_campus_login"
Get-Process -Name 登录器 -ErrorAction SilentlyContinue | Stop-Process -Force
$py = if ($env:CAMPUS_PYTHON) { $env:CAMPUS_PYTHON } else { "python" }
$extra = @()
# Conda 版 Python：ffi / Tcl / Tk 动态库放在 Library\bin，PyInstaller 不会自动收集，需要手动带上
$pyRoot = Split-Path -Parent (& $py -c "import sys; print(sys.executable)").Trim()
$condaLib = Join-Path $pyRoot "Library\bin"
if (Test-Path (Join-Path $condaLib "ffi.dll")) {
    $env:PATH = "$pyRoot;$condaLib;$env:PATH"
    foreach ($dll in @("ffi.dll", "tcl86t.dll", "tk86t.dll")) {
        $p = Join-Path $condaLib $dll
        if (Test-Path $p) { $extra += "--add-binary"; $extra += "$p;." }
    }
}
& $py -m PyInstaller --onefile --noconsole --clean --noconfirm `
    --name 登录器 --icon "$root\icon\campus_icon.ico" `
    --add-data "$root\icon\campus_icon.ico;." @extra `
    --distpath $build --workpath "$build\work" --specpath $build `
    "$root\登录器.py"
if ($LASTEXITCODE -ne 0) { throw "PyInstaller 打包失败 (exit $LASTEXITCODE)" }
Copy-Item "$build\登录器.exe" "$root\登录器.exe" -Force
Write-Host "完成: $root\登录器.exe"