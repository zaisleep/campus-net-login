# 校园网自动登录器 · Campus Net Login

> 西南石油大学校园网（深澜 srun）Windows 一键自动登录工具 —— 配置一次，全程静默托管你的校园网连接。

![Windows](https://img.shields.io/badge/Windows-10%2F11-0A0A0A?style=flat-square&labelColor=0A0A0A&logo=windows&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12%2B-0A0A0A?style=flat-square&labelColor=0A0A0A&logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-0A0A0A?style=flat-square&labelColor=0A0A0A)

## 它解决什么问题

宿舍、教室、实验室里，网线一插或 WiFi 一连，电脑往往要重新打开认证页输学号密码，断线重连后更是反复弹窗。这个工具把这件事完全自动化：

- 开机、插网线、连 WiFi 时**自动检测并登录**，在线时完全静默、零打扰；
- 只有真正需要登录时才出手，成功 / 多次失败会用 **Windows 系统通知**告知结果；
- 平时你只管用网，其余交给它。

## 界面

主配置窗口（极简黑白 · 纯黑底白字，自动跟随系统明暗主题）：

![主界面](screenshots/main.png)

自动更新进度窗（与主界面同风格，可取消）：

![更新进度](screenshots/update.png)

下载完成、等待重启：

![更新完成](screenshots/update-done.png)

## 特性

**核心功能**

- 深澜 srun 认证，支持电信 / 联通 / 移动无线 / 移动有线 / 学生 / 教师六种运营商
- 开机自动连接：**默认开启**，软件启动时自动注册 Windows 计划任务，开机 / 插网线 / 连 WiFi / 睡眠唤醒时自动检测并登录，不常驻轮询
- 智能 WiFi 管理：
  - 有线已连时自动关闭 WiFi 开关（等同系统设置里的 WiFi 开关，不禁用网卡），避免有线 / 无线两条链路同时认证导致网络来回抖动；选择「无线优先」时不动 WiFi
  - 既没插网线、WiFi 开关也关着时，自动打开 WiFi 并连接已保存的校园网（默认 `SWPU-EDU`）
  - 首次使用自动弹一次 UAC 注册最高权限计划任务（开关 WiFi 与后台自动连接需要）；之后双击启动直接复用该任务，不再每次弹 UAC
- 双出口偏好：有线优先 / 无线优先可选
- 一键卸载：清除开机自动连接的计划任务、全部配置与日志、程序本体，不留残留

**体验细节**

- 极简黑白现代界面（纯黑 + 纯白 + 灰度层次，白色反色主按钮），自动跟随系统明暗主题
- 无边框自绘标题栏：去掉系统灰色标题条，内容区顶到窗口最上沿，左侧只留 D 徽标与「登录器」，右上角自绘最小化 / 最大化 / 关闭；拖动、双击最大化、拖边缘缩放、拖到屏幕边缘贴边分屏照常可用（拖动与缩放交给 Windows 原生移动循环，丝滑不掉帧）；更新进度窗、卸载确认窗同样采用无边框自绘样式
- 后台调用系统命令全程隐藏窗口：打开程序不再闪出黑色控制台窗口
- 同风格应用图标：纯黑圆角方块 + 纯白 D，深浅色任务栏均清晰
- 密码可见性切换、回车链式跳转、防重复提交、窗口尺寸记忆
- 日志页自适应窗口，长日志一行完整显示；支持「清除日志」一键清空历史日志

**安全**

- 密码用 Windows DPAPI 本机加密，仅本机本账户可解
- 全程只访问学校认证门户与微软连通性检测地址，无后台联网上报

**自动更新**

- 界面内一键检查 GitHub 最新版本（手动触发，不后台联网）
- 点击「立即更新」弹出同风格进度小窗（进度条 / 百分比 / 下载大小，可取消），完成后自动覆盖安装并重启

## 快速开始

1. 在 [Releases](../../releases) 下载最新版本：
   - `CampusLogin-<版本>.zip`：独立分发包，解压后只有一个 `登录器.exe`，双击即用（推荐）
   - `CampusLogin-<版本>.exe`：单文件主程序，可直接双击运行
2. 双击打开，填入学号、密码，选择运营商
3. 点「保存并测试连接」，看到「外网已连通」即成功

> 开机自动连接默认开启，无需额外设置；如需彻底移除，可在「高级设置」里点「卸载本程序」。
> 首次运行会自动弹一次 UAC 请求管理员权限（用于开关 WiFi 与注册最高权限计划任务），点「是」即可。

## 原理

深澜 srun 认证流程：`get_challenge` 取 token → HMAC-MD5 口令 + SHA1 chksum + XXTEA(srun_bx1) 加密 info → `srun_portal` 登录。协议字段与算法细节均有逐行注释，见 `登录器.py`。

## 开发

- 纯 Python 标准库 + tkinter，无第三方运行时依赖
- 打包（需 PyInstaller）：

```powershell
.\build.ps1
```

- 数据目录：`%LOCALAPPDATA%\登录器\`（config.json / secrets.dat / 登录器.log）
- 日志超过 512KB 自动滚动为 `登录器.log.old`

## 目录结构

```
campus-net-login/
├── 登录器.py          # 主程序（含 srun 认证协议与全部 UI）
├── build.ps1          # PyInstaller 打包脚本
├── icon/              # 应用图标（D）
├── screenshots/       # 界面截图
└── LICENSE
```

## 免责声明

本工具仅用于本人所在学校校园网的正常认证，不涉及任何绕过计费或破坏网络管理秩序的行为。

## License

[MIT](LICENSE)
