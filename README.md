# WAVLINK 系列路由器 upload.cgi 通杀未授权 RCE

WAVLINK 多系列路由器的 `upload.cgi` 在处理 `HTTP_COOKIE` 时使用无长度检查的 `strcpy` 写入固定大小的栈缓冲区。攻击者无需登录即可通过超长 Cookie 触发栈溢出、覆盖返回地址，并借助 ROP 链实现远程代码执行（RCE）。

## 漏洞摘要

| 项目 | 值 |
|---|---|
| 厂商 | WAVLINK |
| Web 服务器 | lighttpd（端口 80，CGI 模式） |
| 漏洞入口 | `/cgi-bin/upload.cgi` |
| 触发向量 | HTTP Cookie 请求头 |
| 漏洞类型 | 栈缓冲区溢出 → ROP → RCE |
| 认证要求 | 无（未授权） |
| 发现时间 | 2026 年 6 月 |

## 影响范围

经多系列固件反编译横向对比，以下系列的 `upload.cgi` 使用相同的无界 `strcpy` 逻辑：

`WN572`、`WN570H`、`WN573`、`WN529`、`WN530`、`WN531`、`WN535`、`WN536`、`WN551`、`WN557`、`NU516` 等 10 个以上系列。

报告选取了两台代表性设备完成完整 ROP 验证：

- **WN570H**（MIPS32 LE）— 极简 4 跳 `execve("/bin/sh", NULL, NULL)`
- **WL-WN572HP3-A**（MT7628，MIPS32 LE）— Store gadget + `system()` 启动 `telnetd`

## 根因

`upload.cgi` 从 `HTTP_COOKIE` 环境变量读取请求头，但没有检查长度就调用 `strcpy` 复制到栈缓冲区，导致返回地址（`$ra`）可被覆盖。不同型号的 libc 基址和 gadget 位置不同，但 root cause 与利用思路一致。

## 两套验证链

| | WN570H | WL-WN572HP3-A |
|---|---|---|
| ROP 策略 | 极简 4 跳 `execve("/bin/sh")` | 链式写命令 + `system()` 启动 `telnetd` |
| 利用效果 | CGI 进程替换为 shell | 在 999 端口开启 telnetd，连入即 shell |

此外，lighttpd 会过滤 `< 0x20` 字节及 NUL，payload 全部采用合法字节；详细 gadget 地址、栈布局与调试过程见完整报告。

## 仓库内容

- [中文完整报告](<WAVLINK_通杀未授权RCE.md>)
- [English report](<WAVLINK_Unauthenticated_RCE_Cross_Series.md>)
- [WL-WN572HP3-A 详细报告](<EXPLOIT_REPORT.md>)
- [WN570H 详细报告](<EXPLOIT_REPORT_WN570H.md>)
- [exploit_execve_sh.py](exploit_execve_sh.py) — WN570H PoC
- [send_payload_v2.py](send_payload_v2.py) — WL-WN572HP3-A PoC
- `EXPLOIT_REPORT/`、`EXPLOIT_REPORT_WN570H/` — 报告引用截图

## 复现

```bash
# WN570H
python3 exploit_execve_sh.py http://<target>:8080/cgi-bin/upload.cgi

# WL-WN572HP3-A（先按脚本中的 TARGET / PORT 修改目标）
python3 send_payload_v2.py
```

完整环境准备与 QEMU 调试步骤见各设备报告。

## 修复建议

1. 用 `snprintf` 或带长度限制的拷贝函数替换 `upload.cgi` 中的 `strcpy`，并在解析 Cookie 前校验长度；
2. 为 CGI 程序启用 stack canary、FORTIFY_SOURCE、ASLR 与 PIE；
3. 限制访问 `upload.cgi` 的来源 IP，关闭不必要的 WAN 侧管理；
4. 对 WAVLINK 受影响系列统一下发固件修复。

## 免责声明

本仓库内容仅用于授权安全研究、漏洞披露和教育目的。请勿在未经授权的设备或网络上使用这些材料。
