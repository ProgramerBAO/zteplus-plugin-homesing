# HomeSing 监控

需要 HomeSing 0.3.1、支持插件状态摘要的 ZTEPlus、Python 3.11+ 和 Prometheus。采集器放在可信主机。无需在路由器上新增监听端口。

1. 在 ZTEPlus 打开 MCP 和 HomeSing 的只读状态授权。使用权限尽可能小的令牌，仅需 router_status 和 adblock_status。不要公开 MCP。HTTP 明文传输令牌，仅在可信隔离网络或加密隧道内使用。
2. 在仓库外创建一个仅运行用户可读的文件（权限 0600），内容是一行完整 Authorization 值，格式为 `Bearer <令牌>`。用编辑器写入，勿放入命令历史。
3. 进入 monitoring 目录，替换下面的主机和文件路径并启动。

~~~sh
export MCP_URL=http://router.example:9099/api/v1/mcp
export MCP_AUTH_FILE=/path/outside/repository/auth
python3 exporter.py
~~~

4. 用 `curl -fsS http://127.0.0.1:9816/metrics` 检查 homesing_summary_ok 和 homesing_native_ok。把 prometheus.yml 的任务合并到 Prometheus 的 scrape_configs，检查配置并重载。默认监听回环。容器环境中按需设置 LISTEN 和 PORT，目标相应改成容器服务名和端口，禁止将无认证的指标端口映射到公网。
5. Grafana 通过 Dashboards → Import 上传 dashboard.json，选择 Prometheus 数据源及 Router 实例。每台路由器使用一个采集器，确保 instance 标签唯一。速率至少需要两个采样点。

## 数据边界

- 采集器只调用上述两个只读接口，不读取订阅。插件每 15 秒向本机宿主报告计数、节点顺序摘要和已有 URLTest 延迟。不提供节点名称、访问域名或订阅链接。标签 node-001 等按节点名称排序，清单变动可能使同一编号对应不同节点。
- 每分钟轮换最多 48 个节点。仅报告最近 25 分钟内的有效延迟，覆盖率仅表示有样本的比例。插件报告过期或授权缺失时 summary_ok 为 0。原生过滤读数独立，native_ok 只表示接口读取成功。
- 分流字节限 HomeSing 接管的 IPv4 TCP。宿主今日统计与插件启动后的独立拦截分列。宿主先拦截时插件不会再收到同一次查询。短窗口增量是估算值。
- 从 0.4.0 起，homesing_blocked_total 也包含启用二次过滤后的连接拦截。设备和域名只在插件本地管理页可见。
