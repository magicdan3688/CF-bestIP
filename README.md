# CF-bestIP

基于 **Cloudflare Workers + GitHub Actions** 的全自动 Cloudflare 优选 IP 测速、真实链路复验与 **Sub-Store 通用订阅**生成工具。

## 核心特性

- **双引擎优选策略**
  - **GitHub Actions 自动链路复验与测速**：每天定时（UTC 02:00 / 14:00，支持手动触发）汇总 HostMonit 三网优选 IP、社区优选域名与 Cloudflare 官方 CIDR 采样，依次执行：
    1. 测速源可用性预检（自动选用可用测速源，异常自动回退）
    2. **真实链路复验**（TCP 443 + TLS 握手 + `/cdn-cgi/trace` HTTP 200 校验，剔除过期/停放/假 IP，提取真实机房 `colo`、平均延迟与丢包率）
    3. **低并发下载测速**（计算真实吞吐量 MB/s，按丢包/延迟/速度综合排序）
    4. 自动更新 `data/best-ips.json`、`data/best-ips.txt` 与 `src/best-data.js` 并提交至 `main` 分支，触发 Cloudflare Workers 自动构建部署。
  - **Worker 运行时实时三网补充**：支持按需融合 HostMonit 三网实时动态优选 IP 与自定义外部优选列表 URL。
- **现代精简协议（面向 Sub-Store）**
  - 仅保留现代常用协议：**VLESS-WS**、**VLESS-XHTTP（SplitHTTP）**、**VLESS-gRPC**、**AnyTLS**（移除已过时的 Trojan 与 VMess）。
  - 默认输出 **Base64 通用订阅**，Sub-Store 直接作为「远程订阅」拉取即可自动识别全部节点并转换为 Mihomo / Clash / Sing-box / Surge / Shadowrocket 等客户端配置。
- **可视化 Web 面板**：访问 Worker 根路径 `/` 即可查看实测优选 IP 排行榜，一键填写配置并生成 Sub-Store 订阅链接。

## Cloudflare Workers 部署（推荐 Git 集成）

1. 登录 [Cloudflare Dashboard](https://dash.cloudflare.com/) -> **Workers & Pages** -> **Create** -> **Workers** -> **Import a repository**。
2. 选择你的 GitHub 仓库 `magicdan3688/CF-bestIP`，保持默认配置（仓库已内置 `wrangler.toml`）。
3. 点击部署即可自动获得 HTTPS 域名，后续 GitHub Actions 每次推送新测速结果到 `main` 分支时，Cloudflare 会自动重新构建上线。

## Sub-Store 使用方式

1. 打开部署好的 Worker 地址（如 `https://cf-bestip.your-name.workers.dev/`）。
2. 填写你的节点域名（SNI）、UUID（VLESS）或密码（AnyTLS），勾选需要的协议与延迟/速度筛选条件。
3. 点击 **生成 Sub-Store 订阅链接** 并复制。
4. 在 Sub-Store 中选择 **订阅管理 -> 添加单条订阅 -> 粘贴链接** 即可。

## 接口一览

| 路径 | 说明 |
| --- | --- |
| `GET /` | Web 可视化配置面板与实测优选 IP 排行榜 |
| `GET /sub` | Sub-Store 通用订阅（默认 Base64，`&format=raw` 输出明文 URI） |
| `GET /ips.txt` | 纯文本优选 IP 列表（支持 `maxDelay`、`minSpeed`、`isp`、`limit` 过滤） |
| `GET /ips.json` | 结构化优选数据 JSON（含测速延迟、速度、机房 Colo 与更新时间） |
| `GET /health` | 健康检查 |
