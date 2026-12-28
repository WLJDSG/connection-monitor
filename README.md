# Flow · 家庭网络

在 NAS 上运行的 Docker 面板，通过 Mihomo 的连接接口每秒只读采样。可选的 AI 自动选优通过独立线程管理三个专用策略组。网页展示实时与历史连接、设备和出口排行、上下行趋势，历史默认保留 14 天。

Mihomo 概览按所选时间段显示代理和直连的流量及占比。用量为上传与下载之和，按连接的实际出口统计，包含排行之外的节点。DIRECT 计入直连，未知、拦截等出口有用量时单列为「其他」。在「流量排行」切换到「设备」可查看各设备的总量及出口用量。分段条的长度按总量最高的设备缩放，展开可查看全部设备。已有分钟记录可直接统计，无需迁移。主路由独立计量。

### 1.8.7 更新

登录后的首页随 HTML 返回统计快照。默认视图预取 1 小时、24 小时和 7 天数据，历史整点汇总在内存中复用。自定义时段只统计完整覆盖的服务器采样区间。

- 可选的服务器流量统计从 `GCP_EGRESS_FILE`（默认 `/run/gcp-egress/status.json`）读取月度字节计数。每台服务器需要稳定的 `id`、`online`、UTC 月份 `month`、秒级时间戳 `vnstat_updated`、`tx_bytes` 和 `rx_bytes`。卡片分别显示所选时段的出入站流量和月度额度。
- 可选的 NAS 监控使用同一镜像单独运行 `python -I -S /app/nas_link.py`，仅采集器使用 Linux 主机网络。通过 `LINK_MAIN`、`LINK_VM` 指定主路由和旁路由地址，`LINK_NIC` 默认为 `eth0`。给采集器挂载 UID 65532 可写的独立目录到 `/records`，再给面板只读挂载该目录到 `/run/nas-link`。每 15 秒采样并探测 TCP 80 端口，历史保留 14 天。

## AI 节点和 OpenClash

同一镜像支持 NAS Docker 和 OpenWrt / iStoreOS Docker。新部署先读 [部署、策略与恢复](ROUTER.md)。通用部署无需额外覆写脚本。公开镜像为 `ghcr.io/wljdsg/connection-monitor:1.8.7`。使用接管前请先备份 OpenClash 配置，不要同时运行多个覆写任务。

| 模板 | 默认行为 |
| --- | --- |
| `compose.router.yaml` | 本机 OpenClash，使用 UCI 自动识别，启用内存接管 |
| `compose.nas-full.yaml` | NAS 连接远端控制器，使用只读挂载的运行配置，启用内存接管 |
| `compose.nas-api.yaml` | NAS 只连接控制器，检测和推荐，不切换 |
| `compose.yaml` | 兼容原有凭证和历史挂载。默认 `FLOW_AI_MODE=off`，观察用 `observe`，已有匹配分组可用 `auto` |

打开 `/#ai`。首次和每小时针对全部候选检测三个服务，包括基础探测失败的节点。每 10 分钟按各服务复测前 20 名和当前出口，自动模式约每分钟复测当前出口。并发最多 6 项，最近 70 分钟内的结果参与统计。节点集合或测速历史整体重置会触发重新检测。手动固定优先于自动，统一选择优先于单项。恢复分服务设置保留原单项偏好。提速需要同轮与近期中位数均改善超过 `max(50 ms, 当前延迟 × 20%)`，正常提速切换有 30 分钟冷却期。当前出口单次复检异常时先等待下轮确认，连续两次失败（或基础测速同时不可用）会立即触发故障切换并复核备用。已有连接不主动断开。

卡片以全部候选为分母，区分通过、部分响应、失败和待测或过期。点击每一格查看具体检查和时间。HEAD 仅验证公开入口，不带用户凭证。未登录 API 的预期状态只表示接口有响应。Claude 登录页需要浏览器验证时不会误判通过；当全池节点均未通过登录页检测时，自动选优会降级按 Anthropic 接口响应延迟排序并标注「登录页未确认」，节点明细仍保留为部分响应 / 仅接口响应。AI 记录保存在数据卷的 `ai-routes.json`。写入端点使用面板认证、来源校验和指定请求头。请只授权可信操作者登录。

完整接管模式在「AI 节点」提供 AnyTLS 兼容检测。默认仅检测，订阅更新后自动识别新节点和参数变化。自动修复可能跳过代理服务器证书校验，须先了解 [风险与适用范围](ROUTER.md#anytls-自动兼容检测)。关闭兼容检测会撤销修复，保留其他接管功能。

## 项目、数据和凭证

下表路径相对于 Docker 主机上检出的项目根目录。

| 位置 | 内容 | 容器内位置 |
| --- | --- | --- |
| `app.py`、`services.py`、`main_router.py`、`dhcp_leases.py`、`device_identity.py`、`web/` | 采集程序、应用识别和网页源码 | `/app` |
| `Dockerfile`、`compose.yaml`、`compose.main-router.yaml`、`.env` | 镜像构建和部署设置。真实凭证独立存放 | — |
| `data/history/traffic.sqlite3` | SQLite 历史数据库。整个 `data/history/` 可读写挂载，包含 SQLite 运行所需的临时文件 | `/data/traffic.sqlite3` |
| `data/credentials/mihomo-token` | Mihomo 控制器密钥 | `/run/secrets/mihomo-token`，只读 |
| `data/credentials/web-password` | 面板网页登录密码 | `/run/secrets/web-password`，只读 |
| `data/credentials/miwifi/` | 可选的小米主路由会话 `session` 和自动续登校验值 `verifier.json` | `/run/secrets/miwifi`，只读 |

`data/` 和 `data/credentials/` 限定 NAS 管理账号访问（`0700`）。历史目录由容器 UID/GID `65532:65532` 管理（`0700`）。凭证文件以组 `65532` 只读（`0440`），让容器能读取显式挂载的文件。若在 NAS 共享目录中新建子目录，先核对 NAS ACL，确保普通共享用户不能遍历 `data/`。源码提交、镜像构建和对外发布包不包含 `data/` 或 `.env`。

当前部署的数据位于 `data/history/`，凭证位于 `data/credentials/`。迁移前的 Docker 命名卷和旧凭证目录已在核对历史数据与挂载后清理。备份运行中的数据库时，用 SQLite 的备份接口，或停采集后备份完整目录。

## 看板使用

- 默认打开 Mihomo 视图。按应用、设备或出口查看排行，点击访问目标可查连接详情。主路由视图独立展示按设备计量的上传和下载，支持按各列排序。
- 时间范围在两个视图之间保留。最近 1 小时按分钟显示，超过 1 小时至 24 小时按 5 分钟显示，更长时间按小时显示。峰值按一个时间段内的上下行之和选取。悬停、触摸或使用方向键可以查看趋势图各点的用量。
- 右上角可在浅色和深色主题之间切换。暂停页面刷新不影响后端采集。打开主路由视图时约每 20 秒刷新，Mihomo 视图每 5 秒刷新。浏览器标签页隐藏时暂停刷新。

## 部署

在 NAS 的项目根目录执行操作。新增部署时，先创建权限受限的数据目录。已迁移的部署无需重新创建。

```sh
sudo install -d -m 0700 -o "$(id -u)" -g "$(id -g)" data data/credentials
sudo install -d -m 0700 -o 65532 -g 65532 data/history
# 需要小米主路由采集时，另建继承容器组的凭证目录。
sudo install -d -m 2750 -o "$(id -u)" -g 65532 data/credentials/miwifi
```

1. 将现有 Mihomo 密钥和网页密码分别写到 `data/credentials/mihomo-token` 和 `data/credentials/web-password`。文件归 NAS 管理账号所有，组设为 `65532`，权限为 `0440`。先核对目录无额外继承 ACL。
2. 复制 `.env.example` 到 `.env`，填写 Mihomo 地址、面板用户名和监听地址。默认使用项目下的 `data/history/` 和 `data/credentials/`。若需指定其他路径，可设置 `MONITOR_DATA_DIR` 和 `MONITOR_SECRET_DIR`。默认绑定 NAS 的回环地址。家庭局域网访问时可将 `BIND_IP` 设为 NAS 内网 IP。
3. 执行 `sudo docker compose up -d --build`。如需主路由采集，请按下方说明追加对应的 Compose 文件。

启用主路由采集后，面板约每 20 秒读取在线设备表，同步路由器提供的设备名称，并记录 IP 与设备的归属时间。实时连接可显示刚采到的设备名，历史连接只按其开始时间匹配已观测的归属。设备排行和应用流量的设备筛选只在整分钟归属明确时分到对应设备；采集前、采集中断、IP 换机过渡或有冲突的时间段保留原 IP。Mihomo 内核连接单独显示，不匹配客户端设备。

`DEVICE_ALIASES` 可给固定 IP 配置手工名称，也可用面板 API 返回的 `@router:…` 设备标识为已关联设备设置别名。设备标识跟随设备，IP 变更后仍沿用别名。排行对已有归属但没有名称的设备显示「未命名设备」，对缺少归属证据的 IP 流量显示「归属未确认」。Mihomo 与主路由的流量仍分别统计。

## 统计口径

- 单条连接显示设备 IP、源端口、目标域名／IP／端口、协议、开始和最后观测时间、上下行、实际节点、策略链、规则，以及 Mihomo 有提供的进程和节点来源。
- 每次采样相减后按分钟累计。进程启动时先建立基线，已有连接的累计值仍能在明细里看到。采集暂停期间的数据可能在恢复时集中计入。
- 连接消失后，用最后观测时间近似结束时间。两次采样之间建立并关闭的连接、结束前的尾量和完全绕过 Mihomo 的流量可能漏记。现有分钟日志没有单条连接数据，无法导入成历史明细。
- HTTPS 通常提供域名及端口，网页路径和查询参数不可见。BT 对端经常只有 IP。服务商可能采用自己的计费方式。
- 基础流量采集仅读取 Mihomo `GET /connections`。完整接管还会向已授权的控制器加载内存配置、探测节点和切换策略组。浏览器无需接触控制器密钥。

## 从 GHCR 启动

以下示例用于基础流量监控。镜像支持 `linux/amd64` 和 `linux/arm64`。要开启 OpenClash 接管，请使用 [路由器或 NAS 完整接管模板](ROUTER.md)。已有部署请保留原有数据卷和凭据，按模板更新 `MONITOR_IMAGE` 或 `FLOW_IMAGE`，避免覆盖现有 `.env`。

```sh
git clone https://github.com/WLJDSG/connection-monitor.git
cd connection-monitor
cp .env.example .env
# 按「部署」建立自己的数据目录与凭证，编辑 .env 设置 MIHOMO_URL。
# 在 .env 取消 MONITOR_IMAGE 一行的注释，然后执行：
docker compose pull monitor
docker compose up -d --no-build
```

镜像不包含密码、控制器密钥、路由器会话、本地配置或历史数据。需要使用主路由采集时，按下方说明准备独立凭证，再给 Compose 命令加上 `-f compose.yaml -f compose.main-router.yaml`。也可从本仓库源码在自己的 Docker 主机本地构建。


`DEVICE_TYPES` 可补充已确认的设备类型，格式与 `DEVICE_ALIASES` 相同。建议为可能换 IP 的设备使用 `@router:…` 设备标识，类型会随设备身份保留。只有 IP 或 MAC 地址、缺少可用名称的设备保留未命名状态。Mihomo 报告为 `Inner` 且无来源 IP 的连接归到「Mihomo 内核」，其他缺失来源的连接显示为「来源未记录」。

## 应用名称

面板用离线域名映射区分产品和服务商，优先采用更具体的域名后缀。找不到网站映射时会显示可用的连接进程，或保留已观测的域名／IP。列表能直接搜索应用名称。历史连接也会按同一份映射展示。你可以在 `.env` 用 `SERVICE_DOMAINS`（例如 `'{"nas.example.net":"家庭 NAS"}'`）添加或覆盖名称。共享的服务域名不能确定具体的软件，HTTPS 连接也无法还原具体网页标题。

## 应用排行与筛选

应用流量从该功能启用后按分钟累计，可在首页按设备和快捷或自定义时段筛选。点选应用查看时段内的下载、上传和出口分布，同时筛出该应用的连接。再点出口可缩小明细范围。连接表自身显示每条连接的累计量，所以跨时段的连接累计量可能包含所选时段以外的流量。升级前的既有连接仍可以检索，旧汇总缺少按应用拆分的数据。

## 小米主路由（可选）

非小米路由器无需小米凭据即可运行。OpenWrt / iStoreOS 或其他基于 `dnsmasq` 的路由器可按 [部署说明](ROUTER.md#设备名自动识别兼容任意路由器) 只读挂载 `/tmp/dhcp.leases`，实现按 MAC 自动识别设备名。

主路由独立采集 `misystem/status` 返回的设备上传和下载计数。在顶部切换「Mihomo」与「小米主路由」，分别查看趋势、排行和明细。两者可能覆盖同一批流量，不提供合并值。首次读取建立基线，采集间隔过长、设备计数重置或路由器重启后重新建立基线。单次增量默认按 `MAIN_ROUTER_MAX_MBPS=2000`（单方向 250 MB/s）过滤路由器计数器异常跳变，设为 `0` 可关闭。

主路由会话默认保存在 `data/credentials/miwifi/session`。容器以只读方式挂载子目录。会话过期时用新值原子替换该文件，采集器下次读取时自动恢复。部署命令为 `sudo docker compose -f compose.yaml -f compose.main-router.yaml up -d --build`。

主路由地址在 `.env` 的 `MIWIFI_URL` 配置，例如 `http://miwifi.com/cgi-bin/luci`。如主路由拒绝使用在其他设备建立的会话，可在 Docker 主机的项目目录运行 `MIWIFI_URL=http://miwifi.com/cgi-bin/luci python3 miwifi-login.py`。请使用与 Compose 相同的主路由地址。本机提示密码时输入小米主路由的管理密码，输入不回显。脚本通过主路由正常登录接口建立 NAS 会话，更新 `data/credentials/miwifi/session` 后采集器无需重启。若更改过 Compose 的凭证目录，请同时为助手传入 `--credentials-dir`。可加 `--check` 只验证登录参数和连通性。

给 NAS 登录助手加 `--remember` 可开启自动续登。管理密码只在登录时使用，长期保存的是可用于主路由登录的等效校验值，同样视为凭据。它保存在 `data/credentials/miwifi/verifier.json`，容器只读挂载，不随镜像或发布包分发。主路由明确拒绝登录后，采集器等待凭据更新，避免反复尝试。修改管理密码后，用同一助手更新凭据。


## 性能与兼容性

服务保持单个采集实例。相同的活动连接只更新共享观测时钟，连接变化时再写入各自的最新详情。查询活动连接的最后观测时间要使用 `collection_metadata.observed` 对应的值或看板接口。连接关闭后，表内的 `last_seen` 与 `ended` 已固化。连接小时计数表 `closed_hours` 用于加速默认时间范围的总数与筛选项查询，首次启动自动回填。精确检索与自定义历史时间仍会访问原始记录。

默认 `/api/dashboard` 保持两组独立数据。页面按需请求 `source=mihomo` 或 `source=router`。运行 `python3 -B -m unittest test_monitor` 可在临时数据库中验证计数、重启、闲置和两组流量的独立性。自 1.4.5 起，SQLite 在内存中进行临时排序和分组，容器根文件系统可保持只读。历史记录仍写入原有数据库。
