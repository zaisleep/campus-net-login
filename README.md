# 校园网自动登录器（Campus Net Login）

西南石油大学深澜 srun 认证的 Windows 自动登录工具。配置一次后，开机、插网线、连 WiFi 时自动检测并登录校园网；已在线时完全静默。

## 特性

- **零打扰**：计划任务触发，需要登录才出手，成功/失败以 Windows 系统通知提示
- **本地加密**：密码用 Windows DPAPI 加密存储，仅本机本账户可解密
- **多运营商**：电信 / 联通 / 移动无线 / 移动有线 / 学生 / 教师
- **双出口偏好**：有线优先（默认）或无线优先，可选
- **手动触发**：双击 exe 直接执行一次连通性检查；界面内可随时查看状态与日志
- **自动更新**：界面内一键查询 GitHub 最新版本（手动触发，不后台联网）；发现新版本后点击「立即更新」，弹出同风格下载进度小窗（进度条 / 百分比 / 下载大小，可取消），下载完成自动覆盖安装并重启

## 使用

1. 下载最新 Release 中的 `CampusLogin-<版本>.exe`（下载后可自行改名为 登录器.exe）
2. 双击打开配置窗口，填写学号、密码、运营商
3. 点「保存并测试连接」，提示外网已连通即成功
4. （可选）安装计划任务实现开机/网络事件自动登录：
   `schtasks /create /tn 校园网登录器 /tr "登录器.exe --headless" /sc minute /mo 15`
   或使用 Release 中附带的 `安装开机自动连接.bat`

## 开发

- 纯 Python 标准库 + tkinter，无第三方运行时依赖
- 打包（需 PyInstaller）：

```powershell
.\build.ps1
```

- 数据目录：`%LOCALAPPDATA%\登录器\`（config.json / secrets.dat / 登录器.log）
- 日志超过 512KB 自动滚动为 `登录器.log.old`

## 原理

深澜 srun 认证协议：`get_challenge` 获取 token → HMAC-MD5 口令 + SHA1 chksum + XXTEA(srun_bx1) 加密 info → `srun_portal` 登录。代码内有完整注释。

## License

MIT
