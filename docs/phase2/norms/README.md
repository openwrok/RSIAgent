# 二期接口冻结包

十二个任务目录放机器可读定义，`index.json` 是总索引。
这里只有定义，还没有接入运行代码或 CI。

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

## 合并次序

- 各任务分支任意次序合并。
- 本索引最后合并，合并前它引用的文件并不齐全。
- 改错误码要同时改 N1 的表和 N4 的 `routes.json`。
  其他目录的 `operations.json`、`commands.json` 用到同一个码时也要改。

## 还不能据以编码

`segments` 没有整段 `pending` 的行。
`partial` 的行：先看该行 `pending`，再看对应条目。

开发通道、编排命令、套接字命令表、一层递归规则已有候选定义。

P0-9 关闭判据逐项见 `closure`，目前有未满足项。

## 裁决定稿的内容

有些取值条文原先没有写明，由 owner 授权的裁决定稿。
已写进规范的，各 `freeze.json` 记为 `determined`，不再单列。
`rulings` 只列仍标 `ruled` 的编号，目前只有 E39。
日后规范文字与它不同时，以规范为准，并回改此处。

## 待定事项在哪里看

- 仍未定、会挡编码的问题：`index.json` 的 `open_rulings`。
  `under_review` 是待定，`ruled_not_written` 是已裁而未写回。
- 全部未决问题：各 `freeze.json` 的 `open_questions`。
- 暂缺内容与原因：各 `freeze.json` 的 `pending`。
- 引用写法 `plan2:<编号>` 指二期规范条目。
