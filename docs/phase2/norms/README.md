# 二期接口冻结包

十三个任务目录放机器可读定义，`index.json` 是总索引。
这里只有定义，还没有接入运行代码。
`n2`、`n3`、`n10c` 中带 `target_path` 的文件已复制到 `conformance-vectors/`，由 `scripts/test_conformance_vectors.py` 核对。

## 目录

- `n1-error-codes`：错误码表
- `n2-resolved-bundle`：V4 解析包与记忆策略
- `n3-host-adapter`：宿主适配合同与向量
- `n4-http-routes`：数据面记忆路由
- `n5-memory-manage-ops`：记忆管理操作与抽取
- `n6-control-plane`：阶段、登记、开发评测
- `n7-views-findings`：视图、观察哨、命令渲染
- `n8-client-local-formats`：客户端命令与本地格式
- `n9-evidence-interfaces`：评测证据链接口
- `n10a-dev-channel`：开发通道与编排命令
- `n10b-meta-trial`：一层递归改进
- `n10c-formal-socket`：正式平面套接字命令
- `n12-promotion-chain`：首次正式晋级链

每个目录的 `freeze.json` 是该目录现状的唯一依据。
`index.json` 与它不一致时，以它为准。

## scope 与 status

- `indexed`：待审段落索引之内。
- `dependency`：索引外，但被索引内段落引用或产出。
- `extra`：其余索引外内容。只是草稿，不属本次冻结。
- 混合文件标 `mixed`，逐条看条目上的 `scope`。
- `candidate`：候选定义，可供实现参照。
- `pending`：未定，不得据以编码。
- `defined_elsewhere`：定义在别的目录，见 `x_see`。
- `pending_parts`：候选文件里仍未定的部分，同样不得编码。
- `pending_anchors`：引用了但尚未并入规范的条款编号。

`index.json` 的段落行另用 `partial`：有定也有未定。

## 改动次序

- 新增任务目录可以先于索引合并，那时索引还没引用它。
- 改目录内容的 PR 在同一次或之后更新索引，合并前两者可能不一致。
- 改错误码要同时改 N1 的表和 N4 的 `routes.json`。
  其他目录的 `operations.json`、`commands.json` 用到同一个码时也要改。

## 还不能据以编码

`segments` 没有整段 `pending` 的行。
`partial` 的行：先看该行 `pending`，再看对应条目。

开发通道、编排命令、套接字命令表、一层递归规则已有候选定义。

首次正式晋级链的定义见 `n12-promotion-chain`。

P0-9 关闭判据逐项见 `closure`。未满足的只剩两行：清单重算与最终冻结评论，都随绑定 PR 完成。
条文审定完成不等于已获批准：`not_met` 的行清掉之前，规范不对实现生效。
`met` 指所需定义已以候选形式入包，不表示已审定或已实现。

## 移交给实现任务的项

`index.json` 的 `handover` 列出要靠实现或实物才能交的项。
它们不属关闭判据（plan2:P0-9），按下面的办法移交。

- 每行给出任务编号、验收编号、所在目录与 `pending` id。
- 任务编号暂缺的行照抄 `blocked_by`（`task_note`）。
- 内容以该目录 `freeze.json` 的 `pending` 为准。
- 合并实现 PR 时，它名下的项要从 `pending` 转为带 SHA-256 的正式条目。
- 一个阶段退出时，名下不应再有这类项。
- 验收编号有一部分由整理者按验收表推断；开工以 `blocked_by` 里的任务为准。


## 裁决定稿的内容

有些取值条文原先没有写明，由 owner 授权的裁决定稿。
已写进规范的，各 `freeze.json` 记为 `determined`，不再单列。
`rulings` 只列仍标 `ruled` 的编号，目前有 E39 与 N10C-P1。
日后规范文字与它不同时，以规范为准，并回改此处。

## 待定事项在哪里看

- 送裁定而未定的：`index.json` 的 `open_rulings`，目前没有；条文没有写明之处见各 `freeze.json` 的 `open_questions`。
  `under_review` 是待定，`ruled_not_written` 是已裁而未写回。
- 暂缺内容与原因：各 `freeze.json` 的 `pending`。
- 引用写法 `plan2:<编号>` 指二期规范条目。
