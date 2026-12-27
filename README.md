# HomeSing

ZTEPlus 的轻量级 ARM64 分流插件。将 sing-box 编入一个 Go 进程，管理页面无需 CDN 或外部数据库。实验版本 0.3.1，适用于支持 RPKG、XZ 入口、插件 DNS 和 TCP 重定向的完整版宿主。非中兴或 ZTEPlus 官方产品。

## 兼容性与实测

在 ZXSLC SR7410、ZTEPlus 2.3.5 上完成从 0.3.0 原位升级、签名源迁移、配置同步与 DNS/TCP 分流测试。其他设备尚未验证。ARM64 安装包约 5.3 MiB，启动需要约 19.7 MiB 解压空间，另需宿主安全余量和配置缓存空间。请先检查所在设备资源。

- 从本仓库 Releases 下载最新正式版和依赖源码归档
- [ZTEPlus 宿主](https://github.com/MiohalationM/zteplus)
- 反馈兼容性请附设备型号、宿主版本、插件版本及脱敏错误信息。严禁粘贴订阅 URL、节点凭据、私钥、设备标识或完整诊断包。

## 使用

1. 从可信来源下载 homesing-arm64.rpkg、homesing.pub、SHA256SUMS.txt。独立核对公钥来源，再运行 rpkg verify -in homesing-arm64.rpkg -pub homesing.pub。
2. 备份配置。关闭其他插件对相同设备的 DNS 和透明转发。导入后先关闭接入范围，启动服务。初始状态只把 DNS 交还宿主，拒绝没有映射的合成地址连接。
3. 从插件菜单进入「配置来源」。在可信管理网络内操作，后台若使用 HTTP 则内容在局域网明文传输。仅使用自己信任的订阅和公钥。
4. 选择一种来源。在线订阅和本地导入读取节点，忽略原有监听、脚本、策略和规则。托管模式使用签名的完整 HomeSing 配置。重新导入会替换本地规则和分组，使用「立即同步」保留覆盖项。
5. 在 ZTEPlus 插件配置里给 DNS 和透明转发选择同一台测试设备，验证直连、代理、广告和内网后再扩大范围。终端需使用路由器 DNS，独立加密 DNS、VPN 或缓存可能绕过分流。
6. 出现问题时先在宿主停用接入或停止插件，清空客户端 DNS 缓存，再检查上游和运行记录。配置来源中的恢复上一版用于切换有效的数据槽，不回滚程序。后续自动同步仍可更新配置。

## 范围和限制

- 仅处理 198.19.0.0/16 合成地址段的 IPv4 TCP。节点协议可以使用 UDP 作为传输。没有通用 UDP 转发、IPv6 透明代理或公网管理入口。
- 简单模式支持 Clash proxies、sing-box outbounds 或常用分享链接及其 Base64 文本。基础国内后缀、本地域名走宿主 DNS，其他走代理。仅覆盖有限后缀，不能替代完整地理规则。
- 支持部分 VLESS TLS、Hysteria2、Trojan、Shadowsocks 节点。非标准参数、复杂传输、跳过证书校验等可能不兼容。只接受可信订阅，检查实际导入数量。HTTPS 订阅不跟随重定向，响应小于 512 KiB，去重后最多 128 个节点。
- 最多 16 个自建组和 256 条域名后缀覆盖。分组引用已移除节点可能阻止更新，调整分组后重试。规则更新会重建核心，已有连接可能中断。自动选择使用 URLTest，手动测速为单独的 HTTPS 204 探测，每次最多并行 3 条。
- 设备范围和上游 DNS 由宿主管理。流量统计仅含本插件跟踪的 TCP 数据。Go 堆内存不等于总 RSS，连接页显示最多 80 条活跃连接，访问管理页须经过宿主认证。
- 数据目录包含节点凭据和订阅地址，包括上一版本。不要公开数据目录、私有配置、日志截图或带密钥的备份。请勿将管理面板暴露到公网。停止或卸载前请备份。可用空间须覆盖解压入口、缓存和宿主保留空间。

## Prometheus 与 Grafana

[采集器、配置与仪表盘导入说明](monitoring/README.md) · [Grafana 模板](monitoring/dashboard.json)

0.3.1 增加宿主 summary:write 权限，每 15 秒通过本机回环接口提交匿名运行摘要。外部采集可选，需单独允许 MCP 读取插件状态。插件不开放新端口，也不会额外发起测速。指标包括 TCP 分流流量、DNS 回退、节点延迟和分层拦截计数。

## 更新周期和换源

「配置来源」一次管理一个来源。签名 Gist 和在线订阅在导入时指定 15～1440 分钟，立即同步沿用已保存周期。换源前请导出手工规则并记录自建组，重新导入可能重置这些设置。恢复上一版仅保留前一个配置快照。独立广告库在「DNS 与广告过滤」单独设置更新间隔。

## DNS 与广告过滤

默认复用 ZTEPlus。宿主先处理本地域名和原生过滤，再把符合接入范围的查询交给 HomeSing。原生模式下不重复加载广告库，也不代管宿主凭据。原生规则和全屋拦截统计请在「DNS 与域名过滤」查看。插件里的「原生」仅表示未开启独立过滤，不代表宿主一定开启了拦截。

打开「DNS 与广告过滤」，可选择独立模式。只填名单即可使用，也可以订阅 Anti-AD、AdBlackDomain 和一个自定义 HTTPS 地址。ZTEPlus 的原生广告过滤关闭时，独立模式仍能处理进入插件的 DNS 查询。两套同时开启时，独立白名单不能推翻宿主已作出的拦截。设备使用外部加密 DNS 或直接访问 IP 时可能绕过域名过滤。

- 在插件内依次判断白名单、黑名单、订阅，然后交给原有分流规则。名单按域名后缀匹配，每份最多 512 行，国际化域名请先转为 Punycode。拦截返回 NXDOMAIN。放行仍受分流规则约束。
- 域名检测发起一次宿主 A 查询，另行匹配当前生效的独立规则。NXDOMAIN 也可能代表域名不存在。统计只计到达插件的查询，排行只用最近 512 次独立拦截，重启清零。
- 预设取自 [Anti-AD](https://github.com/privacy-protection-tools/anti-AD) 和 [ios_rule_script](https://github.com/blackmatrix7/ios_rule_script)，安装包不附带第三方规则。首次启用和定时刷新会联网下载。预设直连失败后尝试第一个 selector，可能产生代理流量。自定义地址仅直连公网 HTTPS 443，不跟随重定向。链接保存在私有数据目录，界面不回显。
- 支持纯域名后缀、简单的 `||domain.example^`、Hosts 精确域名、Clash 域名列表（`+.` 表示后缀）及 DOMAIN 和 DOMAIN-SUFFIX 行。仅处理域名，非完整 Adblock Plus 语法。单份小于 14 MiB，总计最多 55 万条，索引为排序的 63 位域名指纹，存在极低概率哈希碰撞。更新需要额外暂存空间并保留至少 5 MiB 存储余量。
- 支持每 6、12、24、72 小时刷新。下载或校验失败时保留旧配置，到期更新失败约 30 分钟后重试。损坏的本地索引会在启动时回退原生模式。切回原生释放独立索引，名单和来源仍保留。需清除地址时在独立表单勾选移除并保存。独立设置不写入签名配置，也不随分流配置回滚。

## 签名托管

导入包含 Root 和 Key 字段的私有 JSON。Root 为本人 Gist 的 HTTPS raw 目录（末尾斜线），Key 为独立 Ed25519 配置签名公钥的标准 Base64。私钥留在发布端。签名只校验来源与完整性，不能隐藏 Gist 内容。拥有链接者可能读取凭据。

HomeSing.sig 包含 Body 和 Sig 两个 Base64 字符串。对 Body 解码得到原始 JSON 字节，Sig 解码为这些字节的 Ed25519 签名。正文包含 Unix 秒 Time、规则 Gist raw 目录 Base 和文件名到小写 SHA-256 的 Files 映射。先发布 .srs 再发布 HomeSing.json 和签名。一次最多 12 个文件，总载荷不超过 1.5 MiB。在线版本时间不超过七天，拒绝回退。签名方具有配置核心的权限。

配置需符合 core.go 注册的协议和 profiles.go 的结构，首个 DNS server 为宿主上游，包含 dns-in 与 tcp-in、前两条路由分别处理 DNS 和拒绝非域名流量、route.rule_set 为本地数组。管理页不返回完整凭据。旧版同 ID 升级后重新导入原 source.json 可验签复用近期缓存，再点击立即同步。普通用户无需自行搭建发布端。

## 开发

使用 Linux、Python 3.10+、Go 1.26+、Git 和官方 rpkg CLI。build.py 固定 sing-box v1.14.11 源码提交。源码、打包输出与私钥分开存放。构建使用上游的 go.mod / go.sum。

~~~sh
git clone https://github.com/SagerNet/sing-box.git ../sing-box
git -C ../sing-box checkout dd41fd809165ededc39f55d8017713cc7a223b30
here="$PWD"
(cd ../sing-box && go test -tags with_quic,with_utls,http2legacy "$here"/*.go)
python3 build.py --sing ../sing-box --rpkg ../rpkg --key ../signing.key --pub ../signing.pub --out ../dist
~~~

在隔离网络中测试，测试进程会短时监听 1168 和 17968。默认测试使用示例数据。可选 HS_FIXTURE 指向本地私有签名夹具，HS_LIVE=1 启用实际出口测试，HS_DNS 指定测试上游 IP:port。可选 HS_LISTS 指向含 AdAntiAD.yaml 和 AdBlackDomain.yaml 的离线测试目录。勿提交夹具。打包文件按白名单复制。

## 许可证

HomeSing 新增代码按 GPL-3.0-or-later 发布。sing-box 原版权声明见 LICENSE。分发时同时提供本版本完整对应源码和构建说明，保留依赖声明。详见 RELEASE.md。
