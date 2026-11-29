# 固定双 hub 部署

从仓库根目录运行本机打包脚本，使用已有的 macOS 原生产物和 Ubuntu 原生编译产物。两端固定 `--peer`，共享 conv、PSK、ARQ/FEC 配置；每端只有一个转发服务。打包不会连接主机、安装工具链或启动测试。

## 生成部署包

示例配置在 `scripts/kcp-lab/fixed-hubs.example.json`。其中 `192.0.2.10/192.0.2.20` 是文档示例地址。使用前填写实际地址、已有运行账户、产物路径及 SHA256（示例中的全零值必须替换），核对 WireGuard 监听端口。配置中的产物路径相对运行命令时的工作目录。

```sh
mkdir -p .cache/kcp-lab
cp -n scripts/kcp-lab/fixed-hubs.example.json .cache/kcp-lab/fixed-hubs.deploy.json

# 创建双方共用的本地密钥；已有文件时拒绝覆盖。
(umask 077; set -C; openssl rand -hex 32 > .cache/kcp-lab/fixed-hubs.key)

python3 scripts/kcp-lab/package-fixed-hubs.py \
  --config .cache/kcp-lab/fixed-hubs.deploy.json \
  --key-file .cache/kcp-lab/fixed-hubs.key \
  --release v4-20261128 \
  --output .cache/kcp-lab/deploy/v4-20261128
```

已有 PSK 可以直接写入权限为 `0600` 的文件，通过 `--key-file` 指定。升级时保留原密钥；更换 PSK、conv 或模式需要双方协调切换。

默认 ARQ 为 0/0 shards，改为 `"mode": "fec"` 则双方使用 10/3。MTU 默认 1350、窗口 1024、发送预算 1MiB；均显式写入命令。生成器核对 SHA256、原生文件头、地址、端口、账户名及密钥权限，拒绝覆盖输出目录。支持 macOS arm64、Linux arm64 与 x86_64；Linux 可从已有归档读取二进制，也可在 `binary` 字段指定已校验的原生二进制。

输出包含 `macos.zip`、`linux.zip`、各自可检查的包目录及 `plan.json`，另保留 tar.gz 供旧流程兼容。传输文件使用 ZIP。每个包内有二进制、启动脚本、私有密钥、服务定义、校验清单和原生安装器。部署包含密钥，按私有凭据保管；本机原下载和备份不会删除。

节点的 `ip` 是对端可以访问的地址。存在 NAT 端口映射时，可设置 `advertised_kcp_port`，与本机绑定的 `kcp_port` 分开。该字段只记录已确认的映射，不自动探测或刷新；公网地址或映射端口变化后需要更新对端。私网 IP 不能直接作为公网主机的 peer。

## 传输与安装

通过已有 SSH 连接传输对应主机的包。以下命令使用已核对的 SSH 主机密钥：

```sh
scp -o StrictHostKeyChecking=yes \
  .cache/kcp-lab/deploy/v4-20261128/macos.zip kcpfwd@192.0.2.10:~/
scp -o StrictHostKeyChecking=yes \
  .cache/kcp-lab/deploy/v4-20261128/linux.zip kcpfwd@192.0.2.20:~/
```

在 macOS VM 的终端执行：

```sh
umask 077
mkdir -m 700 ~/kcp-stage-v4-20261128
unzip -q ~/macos.zip -d ~/kcp-stage-v4-20261128
sudo sh ~/kcp-stage-v4-20261128/macos/manage-fixed-hub.sh install \
  "$HOME/kcp-stage-v4-20261128/macos"
```

在 Ubuntu VM 将上述 `macos` 换为 `linux`，使用 `linux.zip`。目标机需要配置指定的已有运行账户、sudo、ZIP 解压工具和常规原生命令；Ubuntu 使用 systemd/`ss`，macOS 使用 launchd/`lsof`/`plutil`。未安装 unzip 但已有 Python 的主机可用 `python3 -m zipfile -e 包路径 输出目录`；解包后的安装器通过 `sh` 调用，程序安装权限由安装器设置。目标机不需要 Swift、Xcode或新下载。

安装器先验证所有包文件、系统架构和账户，拒绝占用的 UDP 端口、已有同名版本及非本脚本管理的同名服务。升级会记录原服务文件、启用状态和运行状态；停止旧服务后再次检查端口，以临时文件加原子重命名更新服务定义。启动失败时恢复原服务状态，并返回非零退出码。失败包、旧版本和备份保留，便于诊断；重试使用新的 release ID。

| 内容 | 位置 |
|---|---|
| 版本文件和私有密钥 | `/opt/polar-kcp/releases/<release>/` |
| 原服务及状态备份 | `/opt/polar-kcp/backups/<时间>-<release>/` |
| Ubuntu 服务 | `/etc/systemd/system/polar-kcpfwd.service` |
| macOS 服务 | `/Library/LaunchDaemons/ai.polar.kcpfwd.plist` |
| macOS 日志 | `/opt/polar-kcp/logs/forwarder.log` |
| Ubuntu 日志 | `journalctl -u polar-kcpfwd.service` |

安装由 root 完成，转发进程使用配置中的非 root 账户。服务定义和程序由 root 持有，密钥仅运行账户可读。当前 kcpfwd CLI 通过 `--key` 接收 PSK，具备进程参数查看权限的本机账户可能看到它；密钥不写入服务定义、部署计划或安装日志。

## 检查与回滚

```sh
sudo sh ~/kcp-stage-v4-20261128/macos/manage-fixed-hub.sh status

# 使用安装输出的准确备份目录；Ubuntu 将脚本目录改为 linux。
sudo sh ~/kcp-stage-v4-20261128/macos/manage-fixed-hub.sh rollback \
  /opt/polar-kcp/backups/实际备份目录
```

`status` 展示监督器状态，不输出进程命令行。安装后的启动检查只证明本机服务在运行；还需两端日志确认 epoch ready，并用现有 WireGuard 部署验证握手和业务。WireGuard 对应 peer 的 Endpoint 应指向本机 `127.0.0.1:46001`，`wg_port` 则是本机 WireGuard 实际监听端口。脚本不修改 WireGuard、路由、防火墙或 App/NE 配置；外层 KCP UDP 端口需要在既有网络策略中可达。

回滚会校验当前服务定义仍与该次安装一致，拒绝覆盖后续人工改动，也拒绝重复使用已恢复的备份。原先不存在服务时恢复为未安装状态。两端变更了协议参数时，应协调两端回滚。

同一主机安装/回滚通过 `/opt/polar-kcp/.operation-lock` 串行执行。异常断电留下锁时，先检查其中的 `owner` 和实际进程，确认没有安装器运行后再由管理员移除锁；脚本不会擅自清除可能仍被使用的锁。macOS 文件日志应纳入主机已有的日志轮转策略。

## 已完成的脚本验证

离线测试覆盖配置和 SHA 校验、密钥权限、双方参数一致、首次安装/卸载式回滚、失败升级恢复、原禁用/停止状态恢复、外部改动保护、包损坏、端口占用及操作锁保护。服务监督器在测试中使用桩，文件安装和恢复操作在临时目录执行。

```sh
python3 -m unittest discover -s tests -p test_fixed_hub_deployment.py -v
sh -n scripts/kcp-lab/manage-fixed-hub.sh
```

这些检查不替代目标机真实服务安装和 WireGuard 业务验证。本次脚本没有实际部署 VM。部署的是已评测 v4 产物，已记录的来源校验、性能和外层线格式限制见 `reports/KCP 转发实现与验证.md`；本脚本不改变协议实现或评测结论。
