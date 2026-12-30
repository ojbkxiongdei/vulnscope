# VulnScope 漏洞情报

`site/` 是网站的全部发布内容。已有数据时可以直接打开 `site/index.html`，也可以把 `site/` 内的文件部署到静态托管平台。浏览器只加载本站文件，打开详情时才读取对应的数据分片。

网站默认使用简体中文。点击顶栏或弹窗右上角的 **English** 或 **中文** 即可切换，浏览器会记住选择。切换时保留搜索词、筛选条件、排序和页码。两种界面都支持按中英文漏洞名称搜索，CSV 按导出时的界面语言生成。

**要让网站每小时更新，请将源码和 `.github/workflows/publish.yml` 一起放入 GitHub 仓库，按下面任一方式启用发布。** 单次上传静态文件只得到当前快照。无需常驻服务器、数据库或前端密钥。

## GitHub Pages

1. 将源码推送到 GitHub 仓库，保留隐藏的 `.github/` 和 `.gitignore`。生成的 `site/data/` 与 `.cache/` 不需要提交。
2. 在仓库的 **Settings → Pages → Build and deployment → Source** 选择 **GitHub Actions**。确认仓库允许 Actions 运行。
3. 在 **Actions → 每小时同步并发布漏洞情报 → Run workflow** 选择默认分支并执行。成功后可从部署记录打开网站。

[GitHub Pages 自定义工作流说明](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages)

## Cloudflare Pages

如果只需要当前快照，在 Cloudflare Pages 使用 Direct Upload 上传 `site/` 的内容即可。要定时更新，使用 GitHub Actions 向 Cloudflare Pages 发布。

1. 在 Cloudflare Pages 创建 **Direct Upload** 项目，生产分支名称与 GitHub 仓库默认分支一致。
2. 在 GitHub 仓库 **Settings → Secrets and variables → Actions** 添加下表配置。
3. 将源码推送至仓库，在默认分支手动运行一次工作流。选定 Cloudflare 后会跳过 GitHub Pages 发布步骤。

| 类型 | 名称 | 值 |
| --- | --- | --- |
| Variable | `PAGES_TARGET` | `cloudflare` |
| Variable | `CLOUDFLARE_PROJECT_NAME` | Cloudflare Pages 项目名 |
| Secret | `CLOUDFLARE_ACCOUNT_ID` | Cloudflare 账户 ID |
| Secret | `CLOUDFLARE_API_TOKEN` | 仅授权目标账户的 Cloudflare Pages 编辑权限 |

[Cloudflare Pages 持续集成配置](https://developers.cloudflare.com/pages/how-to/use-direct-upload-with-continuous-integration/)

## 同步和运维

- 默认分支每小时第 17 分钟触发，支持手动执行。默认分支是 `main` 或 `master` 时，推送代码也会触发。GitHub 的计划任务可能延迟，公共仓库长期无活动时会被停用。可在 Actions 查看运行记录、启用工作流并手动补跑。详见 [GitHub schedule 说明](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)。
- 首次构建会下载数百 MB 的全量包并校验官方摘要，之后复用同一基线日的缓存。每次运行都会合并累计增量、补查 CVE 变更日志，移除被撤回的项目，并更新 NVD 和 KEV 数据。
- 整理数据后，按每段原文的 SHA-256 匹配译文缓存。每小时只翻译新增或变更的段落，原文修订后自动生成新译文。首次运行或缓存过期需要全量翻译，工作流最多拆为 16 份并行处理。校验通过后才保存译文缓存并发布。
- 数据构建或校验失败时不发布。GitHub API 暂不可用时，本地若有 24 小时内缓存的版本信息，可复用基线并继续获取最新变更。流水线使用 GitHub 内置的只读令牌查询发布版本。
- 网页按北京时间展示构建时间。通过 HTTP 或 HTTPS 打开的页面每小时检查一次站点快照。超过 3 小时未更新会提示。可在“数据来源”查看上游版本和变更日志时间。
- 默认显示最近 7 个自然日。输入完整 CVE 编号可跨时间范围直查，历史关键词检索请选“全部时间”。图表统计当前时间范围，筛选和搜索作用于列表及 CSV 导出。收藏保存在当前浏览器。

## 数据和原文

| 来源 | 用途 |
| --- | --- |
| [CVE List V5](https://github.com/CVEProject/cvelistV5) | 全部已发布的 CVE 主记录、原始描述、受影响产品及版本、修复和缓解字段、参考链接 |
| [NVD JSON 2.0](https://nvd.nist.gov/vuln/data-feeds) | 用 recent 和 modified 数据补充近期评分及补丁链接 |
| [CISA KEV](https://github.com/cisagov/kev-data) | 已知被利用标记及要求采取的行动原文 |

每个编号展示一份完整 CVE 描述，优先使用英文，保留原始修复和临时措施字段。没有独立修复字段时，程序会尝试从描述中逐字摘录明确提及修复版本的句子。中文列表标题根据产品和 CWE 类型生成，详情保留原始标题与来源链接。若公告只有受影响版本上界，不据此推断安全版本。本站通用建议与原文分开展示。

范围限于上游公开、已分配 CVE 且未被撤回的记录，无法包含未披露或尚无编号的问题。补丁链接、评分和版本信息可能延后补充。请核对厂商公告后操作。分发数据时保留 [NOTICE.txt](site/NOTICE.txt)。

## 中文翻译

构建时使用 [fxtranslate](https://pypi.org/project/fxtranslate/) 和 [Firefox Translations 简体中文模型](https://mozilla.github.io/translations/firefox-models/) 在运行器本地翻译。模型文件通过 SHA-256 校验，无需翻译服务密钥。发布包只包含静态页面和生成的数据，阅读时无需下载模型。

中文界面用“中文机译”标记漏洞描述、修复方法、修复摘录、临时措施及 CISA 处置要求的译文。每段都保留对应的原文和来源链接。长原文可点击“英文原文”展开。英文界面直接展示来源原文。版本和操作步骤请以厂商公告为准。若上游仅提供补丁链接，页面保留链接和本站建议。

## 本地构建

建议使用 Python 3.12，安装 `zstd` 命令行工具。首次运行需联网，建议预留至少 3 GB 临时空间。使用支持 `DecompressionStream` 的现代浏览器查看。

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install --only-binary=:all: --require-hashes -r scripts/requirements-zh.txt
python3 -m unittest discover -s tests
python3 scripts/sync.py
python3 scripts/translate.py
python3 scripts/verify.py --require-zh
python3 -m http.server 8080 --bind 127.0.0.1 --directory site
```

浏览器打开 [本地预览](http://127.0.0.1:8080/)。如果已经有完整的双语 `site/data/`，只需执行最后一条命令。不要将项目根目录或缓存目录作为公开站点目录。
