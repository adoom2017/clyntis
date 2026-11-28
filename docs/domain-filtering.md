# 域名过滤与去广告订阅指南

Clyntis 内置了一个**中立的 DNS 与域名 / IP 过滤引擎**（配置文件中的 `adblock` 字段，以及桌面端与 iOS 端的「去广告」设置），**不内置、也不硬编码任何第三方广告过滤列表**。你可以按需订阅社区维护的过滤规则，或自行编写本地列表与放行规则。

过滤引擎在所有路由规则之前生效：命中的域名会在 DNS 解析阶段被拒绝，且对应的连接（包括规则中的目标或 IP 段）会被直接拦截。

---

## 一、支持的列表格式

Clyntis 支持以下三种列表格式（`format`）：

### 1. `clash`（默认）

兼容 Clash / mihomo `rule-provider` 的 YAML 或纯文本格式，以及经典的逐行规则：

- **YAML 格式**（含 `payload:` 列表）或**纯文本逐行格式**。
- **域名规则**：
  - 裸域名（如 `ads.example.com`）、`+.example.com`（匹配域名及所有子域名）、`.example.com`（匹配子域名）、通配符 `*`、以及 `DOMAIN,example.com` / `DOMAIN-SUFFIX,example.com` / `DOMAIN-KEYWORD,keyword`。
- **IP 段规则**：
  - `IP-CIDR,192.0.2.0/24`、`IP-CIDR6,2001:db8::/32` 或裸 CIDR 网段，在建立连接时拦截。
- 需要请求正文、进程名或正则的规则行（如 `URL-REGEX`、`PROCESS-NAME`、`USER-AGENT`）会被自动跳过，不影响其余规则加载。

### 2. `hosts`

标准 hosts 格式，例如：

```text
0.0.0.0 ads.example.com
127.0.0.1 tracker.example.com
```

支持 `#` 注释，会自动提取其中的域名进行拦截。

### 3. `adguard`

兼容 AdGuard / Adblock 风格的 DNS 过滤语法：

- `||domain^`：拦截该域名及其所有子域名。
- `@@||domain^`：例外规则（放行），用于解除同列表或其他规则的误拦。
- `$important` 修饰符：高优先级拦截或放行，优先于普通 `@@` 例外。
- `$badfilter` 修饰符：使列表内对应的拦截或放行规则失效。
- 仅适用于浏览器页面元素隐藏或 URL 路径匹配的规则（如 `##`、`#@#`、`/path/` 正则等）会被自动跳过。

---

## 二、如何添加订阅

### 方式 A：通过桌面端 / iOS 端界面

1. 打开 **设置 → 去广告**，开启 **启用去广告**。
2. 在 **自定义列表** 中点击 **添加自定义列表**。
3. 填写列表名称、订阅 URL，并选择对应的格式（`clash`、`hosts` 或 `adguard`）。
4. 保存后重新连接（或等待后台自动拉取），即可在「去广告统计」中查看已加载条数与拦截情况。

### 方式 B：通过 `config.yaml`

在配置文件顶层添加 `adblock` 配置段：

```yaml
adblock:
  enable: true
  interval: 86400          # 自动更新间隔（秒），最小 3600
  block-httpdns: true      # 拦截标准公共 DoH/DoT 入口（见第四节）
  quic-fallback: true      # 拒绝无域名的 QUIC (UDP 443) 使其回退到 TCP
  dns-answer: nxdomain     # nxdomain 或 null（0.0.0.0 / ::）
  allow:                   # 用户白名单（始终优先，支持运行期热更新）
    - analytics.example.com
    - +.trusted-cdn.com
  lists:
    - name: awavenue-ads
      url: https://cdn.jsdelivr.net/gh/TG-Twilight/AWAvenue-Ads-Rule@main/Filters/AWAvenue-Ads-Rule-Clash.yaml
      format: clash
    - name: stevenblack-hosts
      url: https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
      format: hosts
```

---

## 三、常用社区过滤列表参考

以下列出社区广泛使用的开源域名过滤列表，你可以根据设备内存（iOS Packet Tunnel 内存限制较严格，建议控制总规则数）和需求自行选择订阅：

| 列表名称 | 订阅地址（URL） | 格式 | 规则量级 | 侧重方向 | 开源协议 |
| --- | --- | --- | --- | --- | --- |
| **AWAvenue-Ads** | `https://cdn.jsdelivr.net/gh/TG-Twilight/AWAvenue-Ads-Rule@main/Filters/AWAvenue-Ads-Rule-Clash.yaml` | `clash` | 约 1,000+ | 国内 App 广告 SDK 与开屏广告域名，误杀极少，适合移动端 | GPL-3.0 |
| **anti-AD** | `https://anti-ad.net/clash.yaml` | `clash` | 约 100,000 | 综合去广告，中文站点与国内生态覆盖较广 | MIT |
| **AdGuard DNS filter** | `https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt` | `adguard` | 约 180,000 | 国际网站广告、隐私追踪与遥测域名（内存占用较高，iOS 慎用） | GPL-3.0 |
| **StevenBlack/hosts** | `https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts` | `hosts` | 约 130,000+ | 全球广告、恶意软件与追踪域名合并列表 | MIT |
| **OISD (Big / Small)** | `https://big.oisd.nl/clash` 或 `https://small.oisd.nl/clash` | `clash` | Small 约 50,000 / Big 约 200,000+ | 兼顾覆盖率与低误杀；iOS 建议使用 Small 版 | —（公共免费列表，使用前请查阅上游说明） |
| **HaGeZi (Pro / Light)** | `https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt`（或 `light.txt`） | `adguard` | Light 约 80,000 / Pro 约 200,000+ | 精细分级的广告、追踪、遥测与恶意域名列表 | GPL-3.0 |

> **提示**：如同时需要处理 Surge / Loon 规则或针对国内 App 的 HTTPS 响应重写，也可参考 [blackmatrix7-surge.md](blackmatrix7-surge.md)。

---

## 四、HTTPDNS 与加密 DNS 的处理

部分应用会绕过系统 DNS，直接向内置的 DoH / DoT 或第三方 HTTPDNS 服务器发起请求，导致域名过滤规则失效。

### `block-httpdns` 的默认覆盖范围

`block-httpdns`（默认开启 `true`）仅拦截**标准全球公共 DoH / DoT 解析器**以及 **RFC / 浏览器金丝雀域名**（端口 `80, 443, 853, 4433, 8080, 8443`）：

- **公共加密 DNS 解析器**（如 `1.1.1.1` / `1.0.0.1`、`8.8.8.8` / `8.8.4.4`、`9.9.9.9` / `149.112.112.112` 及对应的 IPv6 地址，以及 `dns.google`、`cloudflare-dns.com`、`one.one.one.one`、`dns.quad9.net`、`dns.adguard-dns.com`、`doh.opendns.com`、`dns.nextdns.io` 等）。
- **金丝雀域名**（始终返回 `NXDOMAIN`）：`use-application-dns.net`（指示 Firefox 关闭自带 DoH）、`mask.icloud.com` / `mask-h2.icloud.com`（指示 iCloud Private Relay 回退）。

### 按需补充第三方 / 云厂商 HTTPDNS 规则

Clyntis 不再在代码中硬编码特定云厂商或商业 App 的 HTTPDNS 域名和 IP 段。如果你希望连同国内常见云服务或 App 自建 HTTPDNS 一并拦截，可以通过以下两种方式自行添加：

#### 方式 1：作为本地或远程 `clash` 自定义列表加载

新建一个 `.yaml` 或 `.txt` 规则列表（或托管到私有/Gist 链接后加入 `adblock.lists`）：

```yaml
payload:
  # 常见云厂商 / 公共 HTTPDNS 与 DoH/DoT 域名
  - '+.httpdns.aliyuncs.com'
  - '+.httpdns-api.aliyuncs.com'
  - '+.httpdns.alicdn.com'
  - '+.dns.alidns.com'
  - '+.doh.pub'
  - '+.dot.pub'
  - '+.doh.360.cn'
  - '+.httpdns.baidubce.com'
  - '+.httpsdns.baidu.com'
  - '+.httpdns.n.netease.com'
  - '+.hdns.ksyun.com'
  - '+.dig.bdurl.net'
  - '+.dns.jd.com'
  - '+.httpdns.bilivideo.com'
  - '+.httpdns.push.heytapmobi.com'
  - '+.dns.weixin.qq.com'
  - '+.dns.weixin.qq.com.cn'
  # 常见 HTTPDNS IP / CIDR 段（连接层拦截）
  - 'IP-CIDR,203.107.1.0/24'
  - 'IP-CIDR,119.29.29.0/24'
  - 'IP-CIDR,119.28.28.28/32'
  - 'IP-CIDR,180.76.76.112/32'
  - 'IP-CIDR,223.5.5.5/32'
  - 'IP-CIDR,223.6.6.6/32'
```

#### 方式 2：直接写入配置文件的 `rules:`

如果不想单独维护列表文件，也可以把对应规则放在 `rules:` 最前面（注意为 IP 规则加上 `no-resolve` 避免触发额外解析）：

```yaml
rules:
  - DOMAIN-SUFFIX,httpdns.aliyuncs.com,REJECT
  - DOMAIN-SUFFIX,httpdns.alicdn.com,REJECT
  - DOMAIN-SUFFIX,dns.alidns.com,REJECT
  - DOMAIN-SUFFIX,doh.pub,REJECT
  - DOMAIN-SUFFIX,dot.pub,REJECT
  - IP-CIDR,203.107.1.0/24,REJECT,no-resolve
  - IP-CIDR,119.29.29.0/24,REJECT,no-resolve
```

---

## 五、核心选项说明：`allow`、`quic-fallback` 与 `dns-answer`

### `allow`（白名单）

- 优先级高于所有订阅列表的拦截规则。
- 填入普通域名（如 `example.com`）时会自动覆盖其所有子域名；也支持 `+.example.com`、`.example.com` 和 `*` 通配符模式。
- 桌面端与 iOS 端在「去广告 → 白名单」中添加或删除条目时，会通过控制接口（`PATCH /configs` 的 `adblock-allow`）**实时生效**，无需重启核心。

### `quic-fallback`（QUIC 回退）

- 默认开启（`true`）。
- 当应用直接向没有域名信息的 IP 地址发起 QUIC（UDP 443）连接时，拒绝该 UDP 流（TUN 模式下立即回复 ICMP Port Unreachable，避免客户端傻等握手超时），促使其快速回退到 TCP/TLS。
- 回退到 TCP 后，核心即可通过 TLS SNI 嗅探出目标域名，使域名过滤规则得以正常生效。

### `dns-answer`（DNS 拒绝应答方式）

控制被过滤域名在 DNS 层面如何响应：

- `nxdomain`（默认）：返回 `NXDOMAIN`（域名不存在）。绝大多数系统与浏览器能够立即放弃重试，且符合 Firefox DoH 金丝雀域名与 iCloud Private Relay 的标准探测协议（这两类入口域名始终强制返回 `NXDOMAIN`）。
- `null`：返回空地址（IPv4 返回 `0.0.0.0`，IPv6 返回 `::`）。部分应用在收到 `NXDOMAIN` 时会认为网络故障并不断切回内置兜底解析器重试，此时可改为 `null` 让其快速失败。
