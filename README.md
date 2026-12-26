# 密码管理器 Pro · Cloudflare 单文件版（xiaozhou 二开）

> 基于 [`ilikeeu/spassword`](https://github.com/ilikeeu/spassword) 二次开发。把密码管理器的前端与 API 合并在**一个 `_worker.js`** 里，数据存进你自己的 **Cloudflare KV**，登录走 **OAuth（GitHub / Gitee 可切换，当前用 Gitee）**，全站托管在 Cloudflare，不依赖任何服务器。
>
> 本项目站点：<https://mima.fuxicun.top>
>
> **二开改动（相对上游）**
>
> 1. 修复 **OAuth 端点不兼容**：上游写死 `/oauth2/*`，与 GitHub / Gitee 实际端点不符会 404。本版新增 `resolveOAuthEndpoints()` 适配 GitHub 与 Gitee（国内可直连），并适配令牌交换与用户字段映射。
> 2. **新增「秘钥集合」记录类型**：一个网站下可存多个 UUID / API Key / Token 条目，`+` 按钮动态增删行，值独立 AES-GCM 加密、列表脱敏、按需揭示/复制。
> 3. 补齐工程化部署文件：`wrangler.toml`、`package.json`、GitHub Actions（可选），支持控制台接 Git 自动部署或命令行部署。
> 4. 补齐本详细部署文档（控制台 + 命令行两种路径，含 GitHub / Gitee 双平台申请步骤）。

---

## 目录

- [核心功能](#核心功能)
- [部署前须知](#部署前须知)
- [控制台部署（推荐，全程网页操作）](#控制台部署推荐全程网页操作)
- [命令行部署（进阶）](#命令行部署进阶)
- [wrangler.toml 配置说明](#wranglertoml-配置说明)
- [环境变量一览](#环境变量一览)
- [OAuth 应用配置（GitHub / Gitee 详细申请步骤）](#oauth-应用配置github--gitee-详细申请步骤)
- [自动构建（二选一）](#自动构建二选一)
- [配套客户端（油猴脚本 / 浏览器扩展）](#配套客户端油猴脚本--浏览器扩展)
- [日常使用](#日常使用)
- [常见问题](#常见问题)
- [版权与致谢](#版权与致谢)

---

## 核心功能

- **密码管理**：增删改查、分类、批量导入导出、密码强度生成、重复检测、分页浏览。
- **🔑 秘钥集合（二开新增）**：除"账号密码"外，新增"秘钥集合"记录类型。一个网站/服务下可存放多个 key-value 秘钥条目（如 UUID、API Key、Token、密钥对等），表单有「+ 添加秘钥」按钮动态增删行。每条秘钥值独立 AES-GCM 加密存储、列表脱敏、按需揭示/复制，编辑时留空占位即保持原值。适合非用户名密码场景。
- **密码历史**：修改密码自动留痕，误改可一键恢复，历史记录可删。
- **自动填充**（油猴脚本 / Chrome 扩展）：登录页自动识别表单（含无 form 的 SPA 登录页）、智能匹配账户、一键填充、密码变更检测。保存是幂等的：同一域名+同一用户名只保留一条，重复/并发提交不会再存多遍；已有重复可在密码管理页点「清理重复」一键合并（秘钥集合不自动删除）。
- **WebDAV 云备份**：支持坚果云 / NextCloud 等，AES-GCM 加密备份，自动去重恢复。
- **OAuth 登录 + 用户隔离**：支持 GitHub / Gitee 登录（当前用 Gitee），每个账户的数据按 userId 隔离；可选 `OAUTH_ID` 锁定单一账号访问。
- **🔐 秘钥密码（二开新增）**：OAuth 登录后在「云备份」页设置一个秘钥密码（服务端只存 PBKDF2 哈希、不存明文，登录失败按 IP 限流 5 次锁 15 分钟）。之后登录页可用秘钥密码登录同一账号管理全部数据，OAuth 账号无法登录时也不丢访问权；AI / 浏览器扩展 / 油猴脚本可凭它调用 API 读写（`POST /api/master-password/login` 换会话令牌，或请求头带 `X-API-Password: <秘钥密码>` 直连任意 API）。忘记秘钥密码只能用 OAuth 登录后重设。

## 部署前须知

- 需要：一个 **Cloudflare 账号**（免费版够用）+ 一个 **GitHub 或 Gitee 账号**（创建 OAuth 应用用，国内推荐 Gitee）。
- 本项目为**单文件 Worker**：`_worker.js` 同时包含前端 HTML 与后端 API，**无需本地构建前端**，`npm run build` 是空脚本。
- **KV 绑定名固定为 `PASSWORD_KV`**：Worker 代码里写死 `env.PASSWORD_KV`，创建 KV 时命名空间标题可任意，但 `wrangler.toml` 中 `binding` 必须保持 `PASSWORD_KV`。
- **密钥不入仓库**：`OAUTH_CLIENT_SECRET`、`OAUTH_ID` 等敏感值一律在 Cloudflare 后台以「加密 Secret」设置，不写在任何代码/配置/文档里。`OAUTH_CLIENT_ID` 是公开标识（非密钥），可放 `wrangler.toml [vars]`。

---

## 控制台部署（推荐，全程网页操作）

### 第 1 步：创建 KV 命名空间

1. 打开 <https://dash.cloudflare.com> → 左侧 **Workers 和 Pages → KV**（顶部搜索框输入 `KV` 也可）。
2. **创建命名空间**，名称填 `xiaozhou-cloudflare-spassword-kv`（名称随意，便于识别即可）。
3. 创建完成后复制 **ID**（32 位十六进制串），下一步要用。

> 本项目已预置的 KV ID 为 `74c4b27365f44b1887c201660f6f117b`，如你重新创建，请在第 2 步换成你自己的 ID。

### 第 2 步：Fork 仓库并填入 KV ID

1. 在本仓库 GitHub 页面点右上角 **Fork** 到你自己的账号。
2. 在你 fork 的仓库里打开 `wrangler.toml`（网页点铅笔图标编辑），确认 `[[kv_namespaces]]` 段的 `id` 是第 1 步的 KV ID：

   ```toml
   name = "xiaozhou-cloudflare-spassword-web"

   [[kv_namespaces]]
   binding = "PASSWORD_KV"                        # 不可改
   id = "74c4b27365f44b1887c201660f6f117b"        # ← 换成你的 KV ID

   [vars]
   OAUTH_PROVIDER = "github"
   OAUTH_BASE_URL = "https://github.com"
   OAUTH_REDIRECT_URI = "https://你的域名/api/oauth/callback"
   OAUTH_CLIENT_ID = "你的 GitHub OAuth App Client ID"
   ```

   > 先填你自己的域名；域名在第 5 步绑定，回调地址必须与 GitHub OAuth App 中登记的完全一致。
   > **必须先提交再接第 4 步的 Git 自动部署**：`wrangler.toml` 的 `name` 与 Worker 名必须一致。

3. 点 **Commit changes** 提交。

### 第 3 步：创建 OAuth 应用（GitHub 或 Gitee，二选一）

本项目支持 GitHub、Gitee 两种登录，**当前使用 Gitee（国内稳定）**。两个平台的详细申请步骤见[「OAuth 应用配置（GitHub / Gitee 详细申请步骤）」](#oauth-应用配置github--gitee-详细申请步骤)：

- **方案 A · GitHub**：<https://github.com/settings/developers> → OAuth Apps → New OAuth App，回调填 `https://mima.fuxicun.top/api/oauth/callback`。
- **方案 B · Gitee（推荐）**：<https://gitee.com/oauth/applications> → 创建新应用，回调同上，权限勾 `user_info`。

创建后拿到 **Client ID**（写入 `wrangler.toml`）与 **Client Secret**（设为 CF 加密 Secret）。第 4 步的变量按你选的平台填写。

### 第 4 步：创建 Worker 并配置环境变量与密钥

1. 控制台 → **Workers 和 Pages → 创建 → Worker**。
2. 名称填 `xiaozhou-cloudflare-spassword-web`（与 `wrangler.toml` 的 `name` 一致）。初始代码随便填，接 Git 后会被仓库代码覆盖。
3. 进入该 Worker → **Settings → Variables and Secrets**：
   - **明文变量（Variables）**：`wrangler.toml [vars]` 里的 4 项（`OAUTH_PROVIDER`、`OAUTH_BASE_URL`、`OAUTH_REDIRECT_URI`、`OAUTH_CLIENT_ID`）已在配置文件中，**接 Git 部署后会自动写入**，无需手动加。
   - **加密 Secret（Encrypted Secrets）**：点 **Add** 逐个添加：

     | 名称 | 值 | 必填 | 说明 |
     | --- | --- | --- | --- |
     | `OAUTH_CLIENT_SECRET` | 第 3 步生成的 Client Secret | **必填** | OAuth 应用密钥（GitHub 或 Gitee，与所选平台一致） |
     | `OAUTH_ID` | 你的平台数字 id | 可选 | 设了只允许该账号登录；不设则任何授权用户都可访问 |

     > 加密 Secret 只在添加那一刻显示，之后无法回看——**自己留一份私人备忘**，忘了就重设新值。

4. ⚠️ 改完密钥后**必须触发一次部署**才生效：往下接 Git 后 push 一次，或本地 `npx wrangler deploy`。仅在后台改值不部署，运行的仍是旧值。

### 第 5 步：接 GitHub 自动构建（Workers Builds）

Worker → **Settings → Builds → Connect to Git**：

**① 连接到仓库**

| 界面项 | 填什么 |
| --- | --- |
| Git 帐户 | 你刚授权的 GitHub 账号 |
| 存储库 | 你 fork 的仓库（如 `xiaozhou-cloudflare-spassword`） |
| 分支 | `main` |

**② 构建配置**

| 界面项 | 本项目怎么处理 |
| --- | --- |
| 构建命令（Build command，可选） | **留空**；本项目是单文件 Worker，无需构建。保留默认 `npm run build` 也没问题（空脚本，不会报错）。 |
| 部署命令（Deploy command） | **保持 `npx wrangler deploy`** |

> 「启用预览（Enable preview deployments）」默认开启，会用 `npx wrangler preview` 给 PR 建预览，本项目不需要，可**关掉**避免预览任务报错；开着也不影响 main 分支正式部署。

点保存后 CF 立即触发首次构建（几分钟）。以后往 `main` push 任何改动都会自动重新部署。

### 第 6 步：绑定自定义域名

Worker → **Settings → Domains & Routes → Add → Custom Domain** → 填 `mima.fuxicun.top`。

- 域名已托管在 Cloudflare：直接填，CF 自动配 DNS（CNAME）。
- 域名不在 CF：按提示在你 DNS 服务商加一条 `CNAME` 指向 CF 给出的地址。

### 第 7 步：验证

```bash
curl -I https://mima.fuxicun.top
# HTTP/2 200 即站点可访问
```

浏览器打开 <https://mima.fuxicun.top>，点「开始使用 GitHub 登录」，能跳转 GitHub 授权并回到站点显示登录成功，即全部配置正确。

---

## 命令行部署（进阶）

习惯 CLI 可跳过大部分网页步骤：

```bash
# 1. 克隆你 fork 的仓库
git clone https://github.com/你的用户名/xiaozhou-cloudflare-spassword.git
cd xiaozhou-cloudflare-spassword
npm install

# 2. 登录 Cloudflare（浏览器授权）
npx wrangler login

# 3. 创建 KV，把输出的 id 填进 wrangler.toml 的 [[kv_namespaces]].id
npx wrangler kv namespace create "PASSWORD_KV"

# 4. 设置敏感密钥（交互式输入，不会进仓库）
npx wrangler secret put OAUTH_CLIENT_SECRET
npx wrangler secret put OAUTH_ID        # 可选，锁定单一账号

# 5. 确认 wrangler.toml 的 vars 里域名、Client ID 已改成你的，然后部署
npx wrangler deploy

# 6. 查看实时日志（排错用）
npx wrangler tail
```

绑定域名也可以在命令行完成：

```bash
# 域名已托管在该 CF 账户时，用 route 绑定
npx wrangler domains add mima.fuxicun.top
```

> CLI 与 Workers Builds 二选一即可；两者都配也可，但一次 push 会触发两次部署。

---

## wrangler.toml 配置说明

```toml
name = "xiaozhou-cloudflare-spassword-web"   # ① Worker 名，全局唯一，与控制台一致
main = "_worker.js"                          # ② 唯一入口，单文件 Worker
compatibility_date = "2025-01-01"            # ③ 运行时兼容日期
compatibility_flags = ["nodejs_compat"]      # ④ Node 兼容标志

[[kv_namespaces]]
binding = "PASSWORD_KV"                      # ⑤ 固定，代码里 env.PASSWORD_KV
id = "74c4b27365f44b1887c201660f6f117b"      # ⑥ 你的 KV 命名空间 ID

[vars]                                       # ⑦ 非敏感明文变量（会入库、会随部署同步）
OAUTH_PROVIDER = "github"
OAUTH_BASE_URL = "https://github.com"
OAUTH_REDIRECT_URI = "https://mima.fuxicun.top/api/oauth/callback"
OAUTH_CLIENT_ID = "Iv1.ce420dca9b679885"

[observability]
enabled = true                               # ⑧ 打开 Worker 日志
```

要点：

- ③ `compatibility_date` 影响 Workers 运行时行为，升级前建议先 `wrangler dev` 本地验证。
- ⑤ 绑定名**不可改**，改了代码里所有 `env.PASSWORD_KV` 都要同步改。
- ⑦ `[vars]` 里的值会写进公开仓库，**只能放非敏感信息**；Client Secret、OAUTH_ID 用 Secret。
- 明文 Variable 会在每次 `wrangler deploy` 时按 toml 全量同步；Secret 不受影响、永久保留。

---

## 环境变量一览

| 变量名 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `PASSWORD_KV` | KV 绑定 | ✅ | 数据库；binding 名固定，id 填你的 KV ID |
| `OAUTH_PROVIDER` | Variable | 推荐 | `github` 或 `gitee`（二开新增，触发对应端点适配；不填时靠 `OAUTH_BASE_URL` 自动识别） |
| `OAUTH_BASE_URL` | Variable | ✅ | GitHub 填 `https://github.com`；Gitee 填 `https://gitee.com` |
| `OAUTH_CLIENT_ID` | Variable | ✅ | GitHub OAuth App 的 Client ID（公开标识） |
| `OAUTH_CLIENT_SECRET` | **Secret** | ✅ | GitHub OAuth App 的 Client Secret |
| `OAUTH_REDIRECT_URI` | Variable | ✅ | `https://你的域名/api/oauth/callback`，与 OAuth App 登记值一致 |
| `OAUTH_ID` | **Secret** | 可选 | 你的平台数字 id（GitHub / Gitee），设置后仅允许该账号登录 |

---

## OAuth 应用配置（GitHub / Gitee 详细申请步骤）

本项目二开已适配 **GitHub** 与 **Gitee（码云）** 两种 OAuth 登录，通过 `OAUTH_PROVIDER` 切换（同一时间用一个）。**本项目当前使用 Gitee**（国内访问稳定）。

| 提供商 | `OAUTH_PROVIDER` | `OAUTH_BASE_URL` | 授权端点 | Token 端点 | 用户端点 | 国内访问 |
| --- | --- | --- | --- | --- | --- | --- |
| GitHub | `github` | `https://github.com` | `/login/oauth/authorize` | `/login/oauth/access_token` | `api.github.com/user` | 间歇性，不稳定 |
| Gitee | `gitee` | `https://gitee.com` | `/oauth/authorize` | `/oauth/token` | `gitee.com/api/v5/user` | **稳定可直连** |

> 两个平台的 API 都遵循标准 OAuth2，只有「跳转授权页」由用户浏览器访问提供商，换 token 与查用户信息都在 Cloudflare 海外节点完成。所以即使你在国内，用 Gitee 授权页也能全程顺畅。

---

### 方案 A：GitHub OAuth App 申请（详细步骤）

> 适合：能稳定访问 GitHub 的网络环境。GitHub 的 Client ID 形如 `Ov23li...` 或 `Iv1.xxxx`。

1. **进入设置页**：浏览器打开 <https://github.com/settings/developers>，左侧点 **OAuth Apps**，再点右上角 **New OAuth App**。
   - 若提示登录，先登录你的 GitHub 账号。
2. **填写应用信息**（Register a new OAuth application 表单）：
   - **Application name**（应用名称）：`xiaozhou-cloudflare-spassword-web`（随意，会显示在授权页上，建议写站点名便于识别）。
   - **Homepage URL**（主页地址）：`https://mima.fuxicun.top`
   - **Application description**（应用描述，可选）：`密码管理器 Pro 登录授权`
   - **Authorization callback URL**（授权回调地址，**最关键**）：`https://mima.fuxicun.top/api/oauth/callback`
     - ⚠️ 必须与 `wrangler.toml` 的 `OAUTH_REDIRECT_URI` **一字不差**（含 `https://`、路径、无多余斜杠/空格）。不一致时 GitHub 会报 `redirect_uri_mismatch`。
3. **提交**：点 **Register application**。
4. **获取凭证**：进入应用详情页：
   - **Client ID**：直接显示，复制（公开标识，可写入 `wrangler.toml`）。
   - **Client Secret**：点 **Generate a new client secret** 生成，**只显示一次**，立即复制保存（这是密钥，只设为 CF 加密 Secret，切勿写进仓库）。
5. **（可选）限制单账号**：访问 <https://api.github.com/user> 拿到你的数字 `id`，设为 `OAUTH_ID` Secret 后只有该账号能登录。
6. **填入项目**：见下方[「把凭证填入项目」](#把凭证填入项目)。

---

### 方案 B：Gitee OAuth 应用申请（详细步骤，国内推荐）

> 适合：国内网络，稳定可直连。Gitee 的 Client ID / Client Secret 均为 64 位十六进制字符串。官方 OAuth 文档：<https://gitee.com/api/v5/oauth_doc>。

1. **进入第三方应用页**：登录 Gitee 后打开 <https://gitee.com/oauth/applications>（也可从右上角头像 → **设置** → **第三方应用** 进入）。
2. **创建应用**：点 **创建新应用**（或进入 <https://gitee.com/oauth/applications/new>）。
3. **填写应用信息**（按官方"创建应用流程"要求填写）：
   - **应用名称**：`xiaozhou-cloudflare-spassword-web`（授权页显示名，随意）。
   - **应用主页（根 URL）**：`https://mima.fuxicun.top`
   - **应用回调地址（Callback URL，最关键）**：`https://mima.fuxicun.top/api/oauth/callback`
     - ⚠️ 必须与 `OAUTH_REDIRECT_URI` **一字不差**。Gitee 回调时会把 `code` 拼到该地址后。
   - **应用图标 / 简介**：可选，按喜好填写。
   - **应用权限（Scopes）**：**至少勾选 `user_info`**（获取用户 id/昵称/头像，本项目登录必需）。本项目不需要仓库、Issues 等权限，**只勾 `user_info` 最小权限即可**。
4. **提交创建**：点 **创建应用** / **提交**。
5. **获取凭证**：创建成功后进入应用详情页，会生成并展示 **Client ID** 与 **Client Secret**（Gitee 文档原文称 "Clie**n**t ID"，拼写笔误，实际就是 Client ID）。两者都是 64 位十六进制串：
   - **Client ID**：复制（公开标识，写入 `wrangler.toml`）。
   - **Client Secret**：复制（密钥，只设为 CF 加密 Secret，切勿写进仓库）。
   - 若之后忘了 Secret，可在应用详情页重新生成（会使旧 Secret 失效）。
6. **（可选）限制单账号**：Gitee 数字 id 可在个人主页链接或调用 API 获取，设为 `OAUTH_ID` 后只有该账号能登录。

---

### 把凭证填入项目（两平台通用）

选好平台、拿到 Client ID / Client Secret 后，按下面三步填入（本项目当前已按方案 B 配好 Gitee）：

1. 修改 `wrangler.toml [vars]`，Platform 对应填：
   ```toml
   # 方案 A：GitHub
   OAUTH_PROVIDER = "github"
   OAUTH_BASE_URL = "https://github.com"
   OAUTH_CLIENT_ID = "你的 GitHub Client ID"

   # 方案 B：Gitee（国内推荐）
   OAUTH_PROVIDER = "gitee"
   OAUTH_BASE_URL = "https://gitee.com"
   OAUTH_CLIENT_ID = "你的 Gitee Client ID"
   ```
   （二选一，不要两组同时写；`OAUTH_REDIRECT_URI` 两平台相同：`https://mima.fuxicun.top/api/oauth/callback`）
2. 把 `OAUTH_CLIENT_SECRET` 加密 Secret 更新为该平台的 Client Secret：
   - CF 控制台：Worker → **Settings → Variables and Secrets → Encrypted Secrets → Add/编辑**；或
   - 命令行：`npx wrangler secret put OAUTH_CLIENT_SECRET`
3. push 触发自动部署（或本地 `npx wrangler deploy`）。域名与回调地址都不变。

> 切换平台（如 Gitee↔GitHub）时，务必同时更新 `OAUTH_PROVIDER`、`OAUTH_BASE_URL`、`OAUTH_CLIENT_ID` 三项与 `OAUTH_CLIENT_SECRET` Secret，并重新部署；回调地址 `https://mima.fuxicun.top/api/oauth/callback` 两平台通用，无需改域名。

若登录报 404 / `redirect_uri_mismatch` / token 交换失败，按顺序核对：① `OAUTH_PROVIDER` 与 `OAUTH_BASE_URL` 匹配；② 平台后台登记的回调地址与 `OAUTH_REDIRECT_URI` 完全一致；③ Client Secret 已作为 Secret 设置；④ 改完已重新部署。

---

## 自动构建（二选一）

本项目提供两种自动部署方式，**任选其一**：

- **Cloudflare Workers Builds（推荐）**：控制台 **Worker → Settings → Builds → Connect to Git**，见[第 5 步](#第-5-步接-github-自动构建workers-builds)。无需在仓库放密钥，CF 侧托管授权。
- **GitHub Actions**：使用仓库中的 `.github/workflows/deploy.yml`。需在 **仓库 Settings → Secrets and variables → Actions** 添加：
  - `CLOUDFLARE_API_TOKEN`：具有 Workers Scripts 编辑权限的 API Token
  - `CLOUDFLARE_ACCOUNT_ID`：CF 账户 ID

  添加后 push 到 `main` 或手动触发 workflow 即部署。

> 同时开启两者会导致一次 push 触发两次部署，建议只保留一种。

---

## 配套客户端（油猴脚本 / 浏览器扩展）

仓库内提供两个客户端：

- `tampermonkey脚本20250614.js`：油猴自动填充脚本 v3.2.0（已指向 `mima.fuxicun.top`，菜单「🔐 秘钥密码登录」可凭秘钥密码换令牌）。
- `chrome扩展20250611.zip`：Chrome 扩展打包版（v2.4.0，设置页支持秘钥密码登录，默认系统地址 `https://mima.fuxicun.top`）。
- `extension/password-manager/`：扩展源码，改完后重新打包 zip 即可。

扩展安装：Chrome 扩展管理页开启开发者模式，加载 `extension/password-manager` 目录，或解压 zip 后加载其中的 `password-manager` 目录。系统地址也可在扩展设置页修改。

---

## 日常使用

1. 打开 <https://mima.fuxicun.top> → 点「开始使用 OAuth 登录」→ 用 Gitee 完成授权。
2. **添加账号密码**：「添加密码」页顶部类型选「账号密码」，填写站点、用户名、密码（可用内置生成器）；保存后自动分类。
3. **添加秘钥集合**（二开新增）：
   - 「添加密码」页顶部类型切到「🔑 秘钥集合」，填写网站/服务名称（如 OpenAI、我的服务器）。
   - 点「+ 添加秘钥」新增一行，左侧填名称（如 `UUID`、`API Key`、`Token`），右侧填对应的值；可重复添加多行，每行右侧有删除按钮。
   - 表单里的「👤 用户名/邮箱」「🔑 密码」在秘钥集合类型下是**可选**的，用于同时保存该平台的登录账号密码；填了之后扩展在该平台登录页也能自动填充，卡片上会显示用户名和登录密码（可显示/复制）。编辑时密码留空表示不修改，勾选「清除已保存的登录密码」才清空。
   - 保存后卡片以紫色「🔑 秘钥」徽章展示，每条秘钥带「显示/隐藏」和「复制」按钮（值加密存储，点按钮时按需解密）。
   - 编辑时秘钥值显示为占位符，**留空不改即保持原值**；只有输入新值才会更新。
4. **管理密码**：搜索、分类筛选、分页浏览；支持查看/复制/编辑/删除，修改留历史可恢复。秘钥条目的名称也纳入搜索。
5. **云备份**：「云备份」页填 WebDAV 信息（坚果云/NextCloud），测试连接后创建加密备份；恢复时选备份文件+密码，自动去重。秘钥条目随记录一并备份/恢复。
6. **自动填充**：登录任意站点时油猴脚本/扩展自动检测并浮出匹配账户，点击填充；新账户自动保存，密码变更会提示（自动填充针对账号密码类型）。

---

## 常见问题

1. **登录跳授权页后 404 / token 交换失败**：检查 `OAUTH_PROVIDER` 与 `OAUTH_BASE_URL` 匹配（GitHub=`github`/`https://github.com`，Gitee=`gitee`/`https://gitee.com`）、平台后台登记的回调 URL 与 `OAUTH_REDIRECT_URI` 完全一致、Client Secret 已设且已重新部署。详细步骤见[OAuth 应用配置](#oauth-应用配置github--gitee-详细申请步骤)。
2. **页面空白 / 报 `PASSWORD_KV is not defined`**：`wrangler.toml` 的 KV `binding` 必须是 `PASSWORD_KV`，且 id 正确；改完要重新部署。
3. **改了后台 Secret 不生效**：Secret 改完必须重新部署（push 或 `wrangler deploy`）。
4. **扩展检测不到账户**：确认扩展设置里的系统地址是 `https://mima.fuxicun.top` 且令牌已保存；在密码管理器页面先登录。
6. **自动保存存了好多遍**：v2.3.1 扩展 + 最新 Worker 已修复（表单监听只绑一次、服务端幂等保存）。旧重复记录在密码管理页点「清理重复」，预览确认后合并，每组保留更新时间最新的一条。
5. **想只允许自己访问**：把你的平台数字 id（GitHub / Gitee）设为 `OAUTH_ID` Secret，其他账号登录会被拒绝。

排错命令：

```bash
npx wrangler tail                              # 实时日志
curl https://mima.fuxicun.top/api/oauth/login  # 应返回 authUrl（含 github.com/login/oauth/authorize）
```

---

## 版权与致谢

- 上游项目：[ilikeeu/spassword](https://github.com/ilikeeu/spassword)（MIT）。
- 本仓库在其基础上做 GitHub / Gitee OAuth 端点适配与工程化部署改造，保留上游许可声明。
- 密码数据采用 AES-GCM 加密存储；请妥善保管 OAuth 账号与备份密码。
