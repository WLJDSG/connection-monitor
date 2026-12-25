# Flow 1.8.5 · Docker 部署与恢复

一台 Mihomo 控制器只启用一个 Flow 接管实例。每位使用者单独部署，数据和密码保存在各自的 Docker 卷。面板只有管理员账号，请勿对不受信任的用户开放。镜像无需特权、Docker 套接字或 OpenClash 写权限。

| 运行位置 | 选择一个模板 | 需要提供 | 功能 |
| --- | --- | --- | --- |
| OpenWrt / iStoreOS | `compose.router.yaml` | 本机运行中的标准 OpenClash | 自动识别、分流、测速、手动和自动选优、恢复 |
| NAS | `compose.nas-api.yaml` | Mihomo 地址和密钥文件 | 只探测和推荐，无路由写入 |
| NAS | `compose.nas-full.yaml` | 地址、密钥文件、只读运行配置目录 | 与本机接管相同 |

## 1. 加载镜像

从仓库根目录运行对应模板。默认使用公开镜像 `ghcr.io/wljdsg/connection-monitor:1.8.5`，支持 AMD64 和 ARM64。首次启动自动拉取，也可预先拉取。

```sh
docker pull ghcr.io/wljdsg/connection-monitor:1.8.5
```

如使用 AMD64 离线包，在解压目录运行以下命令。后续 Compose 命令在同一终端执行，或把 `FLOW_IMAGE` 写入该部署目录的 `.env`。

```sh
sha256sum -c SHA256SUMS
docker load -i flow-linux-amd64.tar.gz
export FLOW_IMAGE=home-connection-monitor:1.8.0-flow
```

完整接管需要已启用的 Mihomo 控制器、非空密码、规则模式，以及支持按 URL 保存测速历史、校验 HTTP 状态和加载配置内容的内核。先在 OpenClash 保存现有配置。不需要安装 Flow 以外的守护或覆写脚本。已有第三方脚本会先作用于 OpenClash，接管前应处理同名组或重复改写。镜像不会移除这些脚本。

## 2. 选择部署方式

### OpenWrt / iStoreOS

```sh
docker compose -f compose.router.yaml up -d
docker compose -f compose.router.yaml exec -T flow cat /data/web-password
```

没有 Compose 时可以直接用 Docker。

```sh
docker run -d --name flow --restart unless-stopped --network host --init \
  --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges:true --memory 256m \
  -e FLOW_OPENCLASH=local -e FLOW_AI_MODE=auto -e PORT=8127 -e FLOW_LISTEN=127.0.0.1 \
  -v flow-data:/data \
  --mount type=bind,src=/etc/config/openclash,dst=/run/openclash.uci,readonly \
  --mount type=bind,src=/etc/openclash,dst=/openclash,readonly \
  "${FLOW_IMAGE:-ghcr.io/wljdsg/connection-monitor:1.8.5}"
docker exec flow cat /data/web-password
```

Flow 从 UCI 的 config 段读取启用状态、当前文件名、控制端口和密码，只连接本机控制器。运行配置对应 `/etc/openclash/文件名.yaml`，原订阅位于其下的 config 目录。挂载的文件必须允许 UID 65532 读取。容器可以读取挂载目录内的敏感文件，请只使用可信镜像。更换配置文件名、控制器端口或密钥后请重建容器，确保单文件挂载已更新。相同文件名下的订阅换节点会自动识别。

### NAS

在独立部署目录新建 `.env`，填入自己的控制器地址。仅检测模式只需要第一行。将 Mihomo 密钥作为单行文本保存在本目录的 `mihomo-token` 文件，让容器用户可读。不要把密钥写在 URL、Compose、命令行参数或发给其他使用者的包中。

```dotenv
MIHOMO_URL=https://controller.example.invalid
FLOW_RUNTIME_DIR=/mnt/openclash-runtime
FLOW_RUNTIME_PROFILE=active.yaml
FLOW_CONTROLLER_PORT=9090
```

控制器应仅通过可信私网、受保护的隧道或有效 HTTPS 提供。完整接管会把包含节点凭证的完整运行配置提交给该地址。请确认指向自己的同一台路由器。示例中的控制器域名仅作说明。

仅检测会发出网络探测，默认遍历可见代理。可用 `FLOW_AI_SOURCE` 限定现有组名，自动展开嵌套分组。

```sh
docker compose -f compose.nas-api.yaml up -d
docker compose -f compose.nas-api.yaml exec -T flow cat /data/web-password
```

完整接管需要 NAS 通过现有受保护的只读共享或文件系统挂载看到路由器的**当前运行配置目录**。不要使用过期副本或原始订阅目录。模板会把该目录只读挂载到容器的 `/openclash`，不会自行在路由器开共享。只有一份 YAML 时可省略 `FLOW_RUNTIME_PROFILE`。多份时填当前运行文件名。代理或隧道端口与实际控制端口不一致时填写 `FLOW_CONTROLLER_PORT`。容器 UID 65532 需要目录遍历和文件读取权限。切换模板前先停原实例，避免占用同一端口。

```sh
docker compose -f compose.nas-full.yaml up -d
docker compose -f compose.nas-full.yaml exec -T flow cat /data/web-password
```

只有控制器 API 时，Flow 无法从中还原完整 DNS、路由和节点原始配置。此时选仅检测模式。不要用空白配置代替运行文件。

## 3. 打开面板

### 设备名自动识别（兼容任意路由器）

Flow 默认不依赖小米或任何特定品牌路由器：无主路由凭据时只读取 Mihomo 连接数据，并自动隐藏「主路由」页签。也可通过环境变量 `DEVICE_ALIASES` 手动映射静态 IP 名称。

若使用 OpenWrt / iStoreOS / 华硕 Merlin 或其他基于 `dnsmasq` 的主路由器，无需路由器密码，只需把租约文件只读挂载为 `/run/dhcp.leases`（或通过 `DHCP_LEASES_FILE` 指定路径），Flow 会每 20 秒读取一次并按 MAC 自动追踪设备名与 IP 归属（小米主路由凭据存在时优先使用小米采集器）：

```yaml
      - type: bind
        source: /tmp/dhcp.leases
        target: /run/dhcp.leases
        read_only: true
        bind:
          create_host_path: false
```

账号默认 `monitor`，密码在上一步查看，只在本机终端读取。默认只监听宿主机回环地址，使用本机反向代理或从电脑建立 SSH 隧道，例如 `ssh -N -L 8127:127.0.0.1:8127 管理员@主机地址`。在电脑打开 [AI 节点](http://127.0.0.1:8127/#ai)。要修改监听地址，OpenWrt 使用 `FLOW_LISTEN`，NAS 使用 `BIND_IP`。避免暴露到公网，跨设备登录使用 HTTPS 或加密隧道。

每小时所有候选都会检查 OpenAI、Gemini 和 Claude。每 10 分钟复测每项前 20 名和当前出口。自动模式约每分钟复检当前出口。检查不带 AI 账号或 API 密钥。点击结果查看时间、预期状态和失败项。只有公开入口全部符合预期才计通过，不能证明登录、账号权限或模型调用成功。手动固定优先，统一选择覆盖分服务偏好，解除后恢复单项设置。

### AnyTLS 自动兼容检测

适用于 OpenWrt 本机和 NAS 完整接管。使用支持 inline 提供者与逐节点健康检查的 Mihomo。在「AI 节点 → AnyTLS 兼容修复」切换模式。面板选择保存在当前数据卷，优先于初始环境变量 `FLOW_ANYTLS_MODE`。

| 模式 | 检测与应用 |
| --- | --- |
| 仅检测 `observe`（默认） | 先测原配置，连续失败再测替换 SNI，保留证书校验。业务节点不变。 |
| 自动修复 `auto` | 上述两种均连续失败后才测试跳过代理服务器证书校验。按节点应用通过的方案。 |
| 关闭 `off` | 停止兼容检测，移除测试提供者，撤销修复，保留其余接管功能。 |

**风险**　自动修复允许在探测及后续连接中跳过部分 AnyTLS 代理服务器的证书校验。无法确认对端身份，代理凭据及流量可能被截取。只在信任网络并接受风险时启用。优先向订阅方获取正确的服务器证书及 SNI。可设置 `FLOW_ANYTLS_SNI` 指定备选域名，默认 `www.microsoft.com`，不保证适用每一家订阅。

Flow 使用独立的内联提供者 `flow-anytls-probes-v1`，不会把测试副本加进策略组。部分第三方面板可看到该提供者。每种配置经 Google 与 Cloudflare HTTPS 204 入口共测三次，至少两次通过才采用。单次成功按不稳定处理，保留订阅原值。全部失败也保留原值。控制器异常会保留以前的记录并重试。结果仅表示代理连通性。AI 服务另行检测。

首次检测所有符合条件的 AnyTLS 节点。OpenClash 更新运行配置后，新增节点和参数变化的节点自动重新检测。仅改名可沿用记录。异常节点每小时复查，稳定和已修复节点每天重新从原配置开始测试。原配置恢复后撤销修复。并发上限为 4，结果按批合并。接管与修复共用 120 秒重载冷却时间。实际修改仅作用于内存，重载可能短暂影响连接并触发 AI 重新测速。

适用范围为运行 YAML 的 `proxies` 和无 override 的 inline 提供者 payload。外部 HTTP 或文件型提供者、缺少必要连接参数、已跳过验证、固定证书指纹、自定义证书及链式代理不自动修改。含 `include-all`、`include-all-providers` 或测试提供者同名冲突时暂停，避免测试副本加入业务组。API 只读模式无法读取原始配置，不提供此功能。兼容结果以本地带密钥摘要和计数保存在 `/data/anytls-state.json`，面板模式保存在 `/data/anytls-mode.json`。不要共享数据卷或控制器密钥。

## 4. 可选网络策略

默认只注入 AI 专用组和域名规则，保留原 DNS、普通分组和兜底规则。自动组基于当前节点和 provider 动态生成。默认前缀为 Flow，如重名请先恢复再修改 `FLOW_AI_NAMESPACE`。不同 provider 的节点名称应唯一。

如需其他功能，参考 `policy.example.json` 在本机创建 `policy.json`。示例使用保留地址，只演示格式，请替换或移除无关项目。以下各项都可省略。

- `direct` 匹配域名后缀，`direct_exact` 精确匹配，`direct_cidrs` 添加不做 DNS 查询的直连网段。显式直连排在 AI 规则之前。
- `proxy` 将指定域名后缀交给普通代理组。开启 `default_proxy` 只更换末尾 MATCH 或 FINAL 规则的出口，原有分流仍保留。普通组首选自动测速，也可在 Mihomo 策略面板固定节点。
- `ai_regions` 可填地区关键词，例如 `["日本", "新加坡", "美国"]`。按列表顺序匹配节点名，未匹配的放入「其他」。AI 和已启用的普通代理组只显示自动和地区，两个入口共用地区内的节点选择。Flow 统一选节点时也会选中对应地区。
- 启用地区分组后，手动地区节点连续两次测速失败时优先切到同地区连续两次通过的节点。没有同地区备选时，自动组当前节点连续两次通过才会切回自动。分服务固定节点连续两次失败会暂用自动，保留偏好。切换速度取决于测速周期。
- `excluded_nodes` 按完整节点名从 Flow 生成的组排除节点，保留原订阅。此项和 `ai_regions` 仅支持内联节点，使用代理提供者时请省略这两项。默认保持原有平铺列表。
- `ai_domains` 扩展每个服务的后缀列表。默认不把全部 Google 服务并入 Gemini。
- `dns.real_ip` 追加 fake-ip 排除项和已有嗅探器的跳过域名。`nameserver_policy` 为指定域名配置解析服务器。`proxy_resolvers` 指定节点解析服务器。`remove_fallback`、`ipv6`、`store_fake_ip` 均为可选布尔值。未指定项沿用原配置。

在完整接管模式应用策略。下面以 NAS 为例，路由器用 `compose.router.yaml` 替换文件名。配置变更可能短暂影响连接。策略不合法时暂停应用并在页面提示。用空对象 `{}` 可回到默认 AI 策略。

```sh
docker compose -f compose.nas-full.yaml exec -T flow sh -c 'umask 077 && cat >/data/policy.new && mv /data/policy.new /data/policy.json' <policy.json
```

## 5. 关闭与故障恢复

面板点「关闭接管并恢复原配置」。Flow 先记住停用状态，停止探测和选优，然后请求 Mihomo 加载当前 OpenClash 运行文件并检查分组。成功后保留流量统计，重启容器仍保持停用。恢复对象是 OpenClash 未经 Flow 修改的运行配置，包含已有的第三方覆写。要完全使用机场原订阅，请在 OpenClash 中另行停用不需要的其他覆写并重新应用订阅。

**面板打不开时**，先停止 Flow 容器，然后在 OpenClash 点「保存配置并应用」或重启 OpenClash。仅停止容器不能清除已经装入内存的配置。使用 Compose 时在部署主机执行对应的 `docker compose -f compose.nas-full.yaml stop flow` 或 `docker compose -f compose.router.yaml stop flow`。直接运行的容器执行 `docker stop flow`。随后可在路由器执行以下命令，网络可能短暂中断。

```sh
/etc/init.d/openclash restart
```

故障排除前保持容器停用。需要恢复监测时可先将 `.env` 中的 `FLOW_AI_MODE` 设为 `observe` 并重建完整接管模板。若已通过面板关闭接管，切回 `auto` 后还需从面板主动开启。保留卷以保留密码、停用记录和流量历史。
