# FileBrowser + 阅后即焚（burn links）

[filebrowser/filebrowser](https://github.com/filebrowser/filebrowser) **v2.63.23** 的补丁 fork。上游项目已于 2026-09 archive 停更；本仓库在其之上新增"一次性下载链接"功能，仅维护该补丁，不跟进上游大功能。

## 新增功能

在文件列表选中**单个文件**后，操作栏 / 移动端操作条 / 右键菜单出现火焰图标「阅后即焚」：

- 弹窗可设链接有效期（默认 24h），生成后自动复制
- 链接形如 `https://<host>/b/<token>`，指向独立的一次性下载服务
- **落地页不消耗**——先显示文件名/大小 + 下载按钮，防微信/QQ 链接预览爬虫提前烧链
- 第一次**成功下载完成**链接立即焚毁；下载中断可在 grace 窗口（默认 90s）内重试
- 全部失效请求返回 410；token 为 128-bit 随机不可枚举

## 组成

| 组件 | 位置 | 说明 |
|---|---|---|
| FB 后端补丁 | `http/burn.go` | `POST /api/burn/<path>`，复用 Share+Download 权限校验，转发 mint 请求 |
| FB 前端补丁 | `frontend/src/components/prompts/Burn.vue` 等 | 弹窗 + 按钮 + i18n |
| **burnd 侧车** | `contrib/burn/burnd.py` | Python3 stdlib 单文件常驻服务，token 存 JSON，管理 API 走 `/_admin/` |
| burn CLI | `contrib/burn/burn` | `burn mint/ls/rm`，备用管理入口 |

### 部署要点

1. 跑 burnd：`BURN_ROOT=<文件根> BURN_KEY=<随机密钥> python3 burnd.py`（默认 `127.0.0.1:8099`）
2. FB 二进制注入 env：`FILEBROWSER_BURN_URL=http://<burnd 可达地址>:8099`、`FILEBROWSER_BURN_KEY=<同密钥>`
   - FB 若跑在 docker 里，burnd 需监听 `0.0.0.0` 让容器经 bridge 网关可达，路径前缀用 `BURN_STRIP_PREFIX` 映射（如容器内 `/srv` → 宿主机 root）
3. 反代（Caddy）把 `/b/*` 路由到 burnd，公开落地/下载端点；`/_admin/*` 只走内网

## 与上游的代码关系

改动范围（相对 upstream `v2.63.23` tag）：

```
http/burn.go                                  新增：/api/burn handler
http/http.go                                  +1 行路由注册
frontend/src/api/burn.ts                      新增：API 客户端
frontend/src/api/index.ts                     +burn 导出
frontend/src/components/prompts/Burn.vue      新增：生成弹窗
frontend/src/components/prompts/Prompts.vue   +注册 burn modal
frontend/src/views/files/FileListing.vue      +3 处按钮 + headerButtons.burn
frontend/src/css/dashboard.css                #burn 复用 #share 布局
frontend/src/i18n/{en,zh-cn,zh-tw}.json       +词条
frontend/tsconfig.app.json                    +exclude Burn.vue（Options API）
contrib/burn/                                 burnd 侧车 + CLI
```

上游 `LICENSE`（Apache-2.0）不变。
