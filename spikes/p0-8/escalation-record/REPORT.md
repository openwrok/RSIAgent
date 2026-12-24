# P0-8 升级记录（收口汇总）

范围：plan2:D-103 第 1 项 (a)(b)(c) 与 plan2:D-112 第 6 项 (a)～(k)。基线 `df5fc783d9df03d0ef5385b7b27ff0e0de2e5af6`，行号均指基线。全部探路零付费：模型回复为夹具给定或模拟，没有任何真实模型结论。

读法：
- 证据类型四种：**实测**、**裁定**、**读码**、**未测**。**裁定**一律指“裁定（待规范窗口写回并经审定，审定前现状不变）”，不是已实现，也不是已生效。
- **改后通**只指打了该探路补丁（原型，不可直接合入）后在夹具里成立；产品代码没有因本轮探路改变。
- “退出码 0”只表示用例跑完、没有断言失败；清理缺口、a4-parent 与 missing-watermark 的部分用例没有断言，结论取自打印行。
- 时间点写“内核标签之前”“owner 批准”。“内核标签”指尚未发布的 v1.0.1 内核标签，不是仓库里已有的 `rsia-v1.0-kernel`；owner 批准的做法见 `docs/operations.md` 的 “Owner approval” 一节。
- 分报告：[trace-supply](../trace-supply/REPORT.md)、[output-contract](../output-contract/REPORT.md)、[restore-fallback](../restore-fallback/REPORT.md)、[zero-skill-parent](../zero-skill-parent/REPORT.md)、[dev-lineage](../dev-lineage/REPORT.md)、[a4-parent](../a4-parent/REPORT.md)、[missing-watermark](../missing-watermark/REPORT.md)；清理缺口证据先读[共同限定](../cleanup-gaps/evidence/README.md)。

## 1. 结论表

14 点里，基线直接走得通的只有 (h)，(g) 是查清去向；其余 12 点在基线上走不完（其中 (e)、(f)、(i) 本身没有要改的函数缺陷，依赖别的点的改动或待接线、待建的操作）。原型上，7 点改后走通，5 点只走通一部分：plan2:D-103(b) 与 (c)、(d)、(i)、(k)。

| 点 | 结论 | 一句依据（实测，另注者除外） | 限定条件 | 分报告与证据 |
|---|---|---|---|---|
| D-103(a) 零技能父包到候选 | 基线**不通**；改后通 | 基线依次撞 5 处；改后作业成功，父包 0 分、候选满分 | 1 道开发题、空父技能、非 root 等（表下①） | [报告](../zero-skill-parent/REPORT.md) [01](../zero-skill-parent/evidence/01-baseline.txt) [06](../zero-skill-parent/evidence/06-final-new-tests.txt) |
| D-103(b) 加输出契约后可解析 | **部分通** | 合规回答可解析并编译；超长项归类、跨版本恢复、编辑定位三处不通 | 回答为手写夹具；管理作业只测空父技能；真实模型能否照做**未测** | [报告](../output-contract/REPORT.md) [cases](../output-contract/evidence/cases.txt) [resume](../output-contract/evidence/resume.txt) [edits](../output-contract/evidence/edits.txt) |
| D-103(c) 退回步骤与 plan2:D-104 改法 | 只改脚本**不通**；脚本、存储层、门禁三处放宽后通 | 只改脚本时旧程序启动仍隔离；用 `backup.create` 的备份退回也不通 | 仅合成升级；快照与补行用代用法（表下②） | [报告](../restore-fallback/REPORT.md) [04](../restore-fallback/evidence/04-e2e-script-only.txt) [05](../restore-fallback/evidence/05-e2e-after.txt) |
| D-112(6)(a) 零技能三处断点 | 基线**不通**；改后通 | 三处都在，另有第 4 处（开发执行调用不入作业账） | 同 D-103(a)（表下①） | [报告](../zero-skill-parent/REPORT.md) [05](../zero-skill-parent/evidence/05-step4-zero-parent-score.txt) |
| (b) 无宿主登记解析开发态配置 | 基线**不通**；改后通 | 基线冻结档案即拒；独立类型两侧读取器互拒 | 原型只按本命名空间查宿主登记；包记录读取器两通道共用 | [报告](../dev-lineage/REPORT.md) [01](../dev-lineage/evidence/01-before.txt) [03](../dev-lineage/evidence/03-separation.txt) |
| (c) 开发候选作父包的第二代 | 基线**不通**；改后**部分通** | 两代跑通；依赖父侧按历史读取；实例限制引擎里无法核对 | 启用与暂存为原型函数；只用配置评测器 | [报告](../dev-lineage/REPORT.md) [04](../dev-lineage/evidence/04-generations.txt) [05](../dev-lineage/evidence/05-parent-read.txt) |
| (d) `compiler` 服务端派生 | **部分通** | 派生函数与手工值 10 字段相等；控制与模板不提供任何字段 | 只测了函数，**没有接进受理事务**；探索加深步另见 (k) | [报告](../dev-lineage/REPORT.md) [02](../dev-lineage/evidence/02-derive.txt) |
| (e) 编辑模板按代登记 | 改后通 | 跨代复用在付费后 `edit_compile_failed`，按代登记后通过 | 依赖 (c) 的原型；基线走不到第二代；模板由夹具写入，登记操作未接线 | [报告](../dev-lineage/REPORT.md) [04](../dev-lineage/evidence/04-generations.txt) |
| (f) 三个 actor 互异 | 改后通 | 三者不同时全链路成功，任两者相同在注册时被拒 | 互异约束本身不用改代码，全链路依赖 (a) 的原型；开发控制经库函数登记 | [报告](../zero-skill-parent/REPORT.md) [06](../zero-skill-parent/evidence/06-final-new-tests.txt) |
| (g) 无诊断轨迹去向与失败批来源 | **已查清**（基线） | 无诊断失败与未完成轨迹被排除；失败批没有生产供料方；两批皆空时作业成功、0 次调用 | 来源选择为库函数调用（管理操作未接线） | [报告](../trace-supply/REPORT.md) [http](../trace-supply/evidence/http.txt) [mix](../trace-supply/evidence/step-source-mix.txt) |
| (h) `parent_family` 取值 | 基线通 | 任意合法标识符可走通；固定常量经真实路由与一次真实作业走通 | 取固定常量是**裁定**；多身份指针未测 | [报告](../trace-supply/REPORT.md) [header](../trace-supply/evidence/header-chain.txt) |
| (i) 连续两轮 | 基线**不通**；改后**部分通** | 原型函数串起来时，第二轮父包摘要等于第一轮启用的候选 | `rsia evolve cycle` 与启用操作不存在；模型回复由脚本给出 | [报告](../dev-lineage/REPORT.md) [04](../dev-lineage/evidence/04-generations.txt) |
| (j) 无撤权水位行 | 基线**不通**；补 0 级行后通 | 基线作业失败、0 次调用；产品代码不改只补行即通；出生行原型通 | 只对 `optimization.step` 与已跑的测试目标成立（表下③） | [报告](../missing-watermark/REPORT.md) [before](../missing-watermark/evidence/before.txt) [zero](../missing-watermark/evidence/zero-row.txt) [birth](../missing-watermark/evidence/birth-row.txt) |
| (k) A-4 父包与探索步 `compiler` | 基线**不通**；前置补丁上**部分通** | 未启用时 0 次调用即拒；启用后付费通过但观察门拒节点；加深步须用节点技能并改写模板 | `exploration.step` 没有处理函数，全部为库调用；放宽观察门后节点可信（[05](../a4-parent/evidence/05-observation-gate.txt)） | [报告](../a4-parent/REPORT.md) [01](../a4-parent/evidence/01-parent-authority.txt) [02](../a4-parent/evidence/02-compiler-derivation.txt) |

① V3 包、debug 须大于默认栈；只测配置投影评测器；空根用的是正式记录类型；零技能凭证在步骤内编译落库，裁定的写法（根登记时写一次）未测；不可外推到装配后的 `rsia serve`。
② 合成升级指一行合成迁移账加空表或草案 DDL；备份用存储层接口代替，0 级行为预置，离线快照命令未实现；原型带固定编号上限，改判后的编号口径没有端到端重跑。
③ 补行是直接插数据库，离线补行命令未实现；出生行原型的用例须先开通命名空间；对其余测试目标的影响、`ga18` 冷路径、正式权威在冷命名空间签发均未测。

本记录给出 P0-8 要求的三项结果与各点记录，**合入本记录不等于 P0-8 关闭**。还差一步：与 plan2:D-97、plan2:D-104 不一致的各点由规范窗口写回并经审定（plan2:UV-29 随之关闭）；在此之前按未关闭处理。

## 2. 不通的点：须改的函数与最小改动

路径省略时 `E/`＝`crates/evo-engine/src/`，`S/`＝`crates/evo-storage/src/`。“原型”列指哪份补丁做过；写“无”的未实现、未测。括号里的 H-2、A-2～A-4 是须落地的阶段。

| 点 | 函数（位置） | 改什么（按裁定） | 原型 |
|---|---|---|---|
| (a) | `ManagementOptimizationRuntime` 及其 `resolve_inputs`（`E/optimization.rs:2484`、`:2557`） | 按控制记录类型接评测器；空根时父包摘要取零技能包 | [T1](../zero-skill-parent/changes.patch)（其中步骤内编译落库**不可合入**） |
| (a) | `authorize_empty_root`（`E/formal_authority.rs:3682`）与开发根登记（新） | 同一写事务各写一次零技能凭证，步骤内只读、按历史读取；旧库在升级步骤里由服务端补写（须幂等）；使用时缺这条记录就明确拒绝，不顺带补写 | [读回补丁](../dev-lineage/zero-skill-readback.patch)只试了“写一次、历史读取” |
| (a) | `load_bundles`、`execute_frozen`（`E/development_projection.rs:762`、`:788`、`:862`） | 只对父侧零技能基线放行空正文并记 0 分（仅配置投影评测器；模型投影评测器须真实执行）；候选正文为空在 `EditCompiled` 前以 `edit_compile_failed` 结束（H-2） | T1 |
| (a) | 两个评测器的开发执行（`E/development.rs:2753`、`:2833`、`:3106`；`E/development_projection.rs:1536`） | 开发调用记入作业账；认领检查补三处（已有回执、预留前、派发前同事务） | T1 只做记账；三处检查无，且须与 future 装箱同做 |
| (a) | 预留入口与作业账目（`E/dispatch.rs:5666`、`:6148`） | 作业分组只收带认领的预留；外来行、缺行时以带名终态收尾，不永远排空中 | 无 |
| (b)(c) | `resolve_current_compiler_inputs_inner`（`E/formal_authority.rs:7924`）、两个主体检查（`:8454`、`:8510`）、`stage_current_bundle_in_session`（`E/release_store.rs:3069`） | 开发态独立类型与分支；开发候选在 `TerminalCandidate` 同一事务内由服务端暂存；全实例判定正式宿主为 0；父授权按候选 id 分键，与启用记录分开（A-3） | [T4](../dev-lineage/changes.patch)（非同事务；只查本命名空间） |
| (b)(c) | 包记录与候选 id（`E/compiler.rs:555`、`:605`） | 凭证每候选一份、对编译闭包与本步来源建边、清除后不重写；候选 id 含作业身份（公式见分报告） | 无 |
| (b) | `register_host`（`E/formal_authority.rs:3532`）、启动参数处理 | 反向拦截：首条正式宿主登记处查开发通道；正式实例带开发自举参数以退出码 2 拒绝（A-3／H-2） | 无 |
| (c) | 应用快照建边（`E/release_store.rs:1233`，现在只在有发布时建） | 开发通道快照对所引候选建边（A-3） | 无 |
| (c)(k) | 受理处（`E/dispatch.rs:1668` 起） | 每步来源数、代数、并集数都有上限，初值见规范修订稿；超出返回 `lineage_limit_exceeded`（随本步控制） | 无 |
| (c)(k) | 预留来源（`E/broker.rs:1033`、`:1113`、`:1243`；`S/lifecycle.rs:1764-1808`） | 优化侧每次付费调用登记整份本步控制的来源；无登记行时回退读取（随本步控制） | 无 |
| (k) | 编译输入使用记录（`E/optimization.rs:1636-1655`） | 搜索父包不同于批准父包时补边（A-4 前） | 无 |
| (d) | `OptimizationStepManagementRequest` 与受理（`E/dispatch.rs:253`、`:8480`） | 两种实例的 `compiler` 全部服务端派生并冻结进私有输入新版；旧版请求只许同键重放，升级后不再产生新预留（`:2641-2657`，H-2）；私有输入新版对父记录、本步控制建边（`:1704`） | 只有派生函数 |
| (d)(f) | `development.control.register`（`crates/evo-core/src/management_registry.rs:267`，处理待接线） | 只收封闭参数：整份控制超过请求体上限（`crates/evo-http/src/lib.rs:38`）（H-2） | 无 |
| (g) | `record_trace`（`E/service.rs:689-696`）、来源授权接线处、`cycle` | 轨迹入口拒收诊断与空白、超长摘录；授权处拒收带诊断的来源；`cycle` 前置核对（A-2／H-2／A-3） | 无 |
| (h) | `rsia capture`（新） | 固定常量与正文首行（A-2） | 无 |
| (e)(i) | 无产品函数缺陷 | 按代登记模板；启用／停用管理操作与 `rsia evolve cycle` 待建 | T4 用原型函数 |
| (j) | 五处首写（`S/lib.rs:5150`、`:5711`、`S/typed_budget.rs:583`、`S/budget.rs:5768`、`:3664`） | 首次真实写入时落 0 级行；已有实例离线补行 | [T6](../missing-watermark/changes.patch) |
| (j) | 另 4 处同类读取（`S/replay.rs:598`、`:2116`，`E/streaming_evaluator.rs:6982`，`E/import.rs:4070`） | 不改，随 0 级行而通，逐处见 [missing-watermark](../missing-watermark/REPORT.md) 4.3 节 | 不需要 |
| (j) | `E/formal_authority.rs:3940`、`:7956`、`:5978`；`E/development_projection.rs:164` | 二期收紧为缺行即拒；一期不改 | 前三处有[对照补丁](../missing-watermark/tighten.patch) |
| (j) | `E/seeds.rs:745` | 二期去掉“等于 0”的条件，与落 0 级行同一个 PR（裁定；验收四条见 missing-watermark 4.3 节） | [补丁](../missing-watermark/level-zero.patch)，四条验收在库函数一层实测通过 |
| (c)(k) | `verify_observed_report_in_session`（`E/development_projection.rs:2254`、`E/development.rs:2305`） | 控制拆成基础控制与服务端派生的本步控制；观察事实的来源与候选编译闭包来源之并集，恰等于本步控制所列来源（A-3） | [T7](../a4-parent/changes.patch) 只在配置评测器上试了“允许多列血缘” |
| (k) | `exploration.step` 处理函数（新）、`register_world`（`E/exploration.rs:648`） | 按决策动作取搜索父节点、派生 `compiler`、改写模板；元实验世界父包由开世界时服务端选定授权；父闭包已撤即拒登记 | 无（夹具代做） |
| (k) | 暂存与并发名额（`E/exploration.rs:1332`、`:1973`） | 节点结算同事务按步暂存；认领时一并核名额；按候选读凭证 | 无 |
| D-103(b) | `suggestion_outcome`（`E/optimization.rs:376`），配合 `validate_edit`（`crates/evo-core/src/skill_edit.rs:547`） | 可凭单次回答判定的错误一律 `suggestion_shape_invalid`；模型回答不得使作业落入 `step_error_*` | 无 |
| D-103(b) | 同上与请求构造（`E/optimization.rs:3095`、`:3105`） | 模型侧按原文定位的严格结构转 v1 编辑；每批上限按可用总数与批数收紧（排序未放行时更小）；契约整体重写 | [T2](../output-contract/changes.patch) 只加现稿第五段，**现稿不得照此合入** |
| D-103(b) | 离线升级命令（新） | 扫描数据库，确认没有未关闭的预算执行，并列出未结束的旧版 `optimization.step` | 无 |
| D-103(c) | `verify_db_schema` 旁新增可信库读取、`verify_delta`（`scripts/restore_backup.py:527`、`:681`） | 只放宽可信库的迁移账读取 | [T3](../restore-fallback/changes.patch) |
| D-103(c) | `load_backup_migrations`、`read_control_plane_facts`（`S/lifecycle.rs:1842`、`:4998`）、`verify_restored`（`E/startup_gate.rs:314`） | 同上，只对可信库 | T3（其中固定编号上限已被后续裁定改掉，见第 5 节） |
| D-103(c) | 升级前备份（新离线命令） | 停机离线快照替代 `backup.create`，与补行合为一条命令 | 无 |

## 3. 与 plan2:D-97、plan2:D-104、plan2:D-112 写法不一致处

| 条款与项 | 实测（另注者除外） | 处置 |
|---|---|---|
| D-97 第 1 项（断点清单） | 多第 4 处：开发执行调用不入账，作业停在排空中 | 裁定 |
| D-97 第 1 项 ② 所涉凭证 | 撤权后同内容在新水位报身份复用；包全文清不到 | 裁定：零技能凭证在根授权登记时写一次；候选凭证每候选一份 |
| D-97 第 1 项 ③ | 结果一致；原型不执行目标直接记 0 | 裁定：仅配置投影评测器允许 |
| D-97 第 2 项 | 控制按类型解码可行；`identity_only` 无显式拒绝；代际≥2 时观察门与控制来源不能同时满足 | 前两项照现文在装配时实现；来源规则为裁定 |
| D-97 第 4 项 | 终态码条款间不一致；超长归类不符；契约按段标签指代但标签不发给模型；条数配置不进请求；作业对象体只经引用可达摘要 | 裁定 |
| D-97 第 5 项 | 出厂 `serve` 传 `None`（读码，`apps/rsia/src/main.rs:294-302`） | 装配本身**未测** |
| D-97 第 6 项 | 受信 Host 自报诊断即可进失败批；失败批无生产供料方 | 裁定：拒收自报诊断；失败批二期恒空记为已知限制 |
| D-97 相关（撤权清理） | 撤来源后请求体、回复体、编译输入使用记录仍含派生正文 | 裁定：一期登记为已知限制，二期在装配优化运行时的 PR 合并之前修（第 7 节 G、H） |
| D-104 第 1 项 | 只改脚本，恢复成功但启动被隔离 | 裁定：扩到启动门禁与存储层；迁移编号口径裁定后仍待复核 |
| D-104 其余各项 | — | 本轮**未探** |
| D-112 第 1 项 | 类型级分离成立；包记录读取器两通道共用 | 裁定：开发态包凭证另立格式，两侧互拒 |
| D-112 第 2 项 | 引擎无实例种类概念；只按命名空间查宿主可绕过；探索链路不查“当前启用”，按它查则一个指针下三组只过一组 | 裁定：判全实例正式宿主为 0；“当前启用”只管 `optimization.step` 与日常探索世界，元实验世界另行授权 |
| D-112 第 3 项 | 控制与模板不提供任何字段；加深步搜索父节点不是父包 | 裁定：由档案登记、父引用、当前水位派生；探索步按动作派生 |
| D-112 第 4 项 | 一致 | 无 |
| D-112 第 5 项 | — | 本轮**未探** |
| D-112 第 6 项 (j) | 无行读取处多于条文所列，清单见 missing-watermark 4.3 节 | 裁定：出生行与离线补行；补行前扫描含幂等回复体，二期实现时逐列列出全部存 JSON 正文的列及查或不查的理由 |
| D-112 第 6 项 (k) | 见第 1 节 | 裁定（父包授权、派生、暂存、撤权作废）；血缘上限验证见第 4 节 |

其他条款的不一致处见各分报告的对照表，本记录不重抄。

## 4. 分报告里“建议”与待定项的下落

### 4.1 分报告里写过的

| 来源 | 内容 | 现状 |
|---|---|---|
| a4-parent §6 | 血缘深度上限须在默认栈下验证（原文“建议，待裁”） | 裁定：列为必补项，见 6.1；**未测**；上限初值待复核 |
| restore-fallback §2 第 2 项、§4.2、§5 | 可信库多出迁移的编号上限（待审定） | 裁定改判：不设固定上限，自带集合之后须连续无缺口且成功；待复核，复核前不打内核标签 |
| restore-fallback §2 第 3、4 项、§5 | 停机离线快照；0 级水位行与补行（待审定） | 裁定；补行判据以 missing-watermark §6 为准 |
| restore-fallback §7 | 撤权增量重放是否需要可达 | 裁定：产品路径走不到，不作升级验收预期 |
| restore-fallback §7、§8 | 退回窗口关闭条件；plan2:A0A-15 验收文本；plan2:LC-07 判据与 WAL 前提 | 裁定：升级后出现备份清单外的命名空间即关窗；拒绝分命令行与函数两层核对，另核首次启动通过与单一调用点；LC-07 先停服做检查点，判据限于主库与除 WAL 附属文件外的目录 |
| trace-supply §4.5、§5 | 多于一批上限的来源由客户端前置拒绝；两批皆空时打印原因 | 归重写稿；每步来源个数另有裁定上限（待复核） |
| trace-supply §6 | 两处勘误（`parent_family` 指向的探路点；plan2:UV-29 的点数） | 裁定：照改，不改规则，不必审定 |
| output-contract §4～§6 | 归类、编辑定位、条数上限、计数口径、升级排空 | 均裁定；编辑定位结构与每批上限公式待复核 |
| zero-skill-parent §5、§6 | `identity_only` 显式拒绝；按类型构造评测器 | 照现文实现，随装配任务；**未实现** |
| zero-skill-parent §6 | 认领检查、外来账本行收尾、包凭证身份 | 裁定；收尾规则与凭证身份待复核 |
| dev-lineage §5、§6 | 写明分离层级、父侧读法、回退路；plan2:LC-06c 链路列任务项 | 前三项裁定；任务项按现有规则直接定：只把本属 A-3 的列入，见 6.1 |
| a4-parent §5 | 写明来源规则；并发上限下经派发器排队 | 裁定 |
| missing-watermark §5、§6 | 无行即拒不返回 0；离线补行与扫描处置 | 裁定；新离线命令的登记名待复核 |

### 4.2 分报告之外仍开着的

| 事项 | 状态 |
|---|---|
| 登记后任何撤权（含无关来源）使未结束的世界作废、整条流程在新实例重开 | **须 owner 最终拍板**；备选是三组同轮一起重开 |
| 启用期间的会话轨迹再作来源，没有边回到所启用的候选 | **须 owner 选定**，期限为开发通道启用操作合入前；选定前不接收这类轨迹作来源。选项：一起清除／不拿来学习／不受影响 |
| 任务池真题的评分合同 | 规范窗口起草，A-3 入口前写定 |
| 只用小题能否关闭 plan2:LC-06c | 待复核 |
| 升级后沿用原档案继续晋升 | 待复核（裁定前写法见第 6 节） |
| 已启用过开发通道又全部停用的实例能否转正式 | 待复核（现按不能） |
| 本步控制拆分、A-4 父包授权、服务端派生 `compiler` | 裁定，待复核 |
| 新式供应商登记换构建后旧发布被拒（第 6.2 节） | 裁定：内核标签之前修（plan2:A0A-20），历史读取改按登记自带的源码摘要核对，见 6.2 |
| 清理缺口处置 | 裁定，逐项见第 7 节 |

## 5. 勘误与被后续裁定改掉的写法

| 报告与位置 | 原写法 | 应读作 |
|---|---|---|
| restore-fallback §3（第 77 行） | 给 `root_budget%` 表加列会使恢复被拒 | **仅该表非空时成立**（[08](../restore-fallback/evidence/08-schema-probes.txt) 测的是非空的 `root_budgets`）。给空表加列会放行；列改名、在前缀外新建账本表也放行（实测，原始输出不在本目录）。前缀内新建空表仍拒。因此后续迁移不得靠这道比较发现预算表结构变化 |
| dev-lineage §2.6、§7 | 停用后以零技能父包重来 | 见 a4-parent [“对前一份报告的更正”](../a4-parent/REPORT.md)（裁定：请求显式写空根即可，不要求先停用） |
| dev-lineage §2.3 | 派生原型 | 只由测试直接调用，未接进受理事务（同上更正节第 1 条）；原型的“父侧按历史读取”不可照搬到正式父包 |
| dev-lineage 对 (i) 的结论 | 通 | 部分通：命令与启用操作都不存在 |
| restore-fallback §2 第 2 项、§4.2 | 编号只能是固定的两个 | 已改判，见 4.1 |
| restore-fallback §2 第 4 项 | 任一判据不满足即不补 | 撤权痕迹类命中硬拒；仅“水位为空”的记录可凭操作者显式同意放行（裁定） |
| restore-fallback §2、§5 | 以“签名”为时间点 | 指内核标签之前。私钥签名已停用，改由 owner 批准，做法见 `docs/operations.md` |
| output-contract §4 条数上限 | 只按批数分 | 还受排序是否放行影响（裁定） |
| zero-skill-parent §6 首条 | `formal_local_host` 暂存写的包记录是否受影响未测 | 清理残留已测得（第 7 节 B） |

## 6. 实现次序与 A-3 前置

### 6.1 次序与合批（裁定，另注者除外）

1. 零技能凭证与候选凭证两侧同一批合入；认领检查、外来账本行收尾、future 装箱同一批合入。
2. 零技能凭证：**先判档案版本，再决定是否编译**——“编译失败整条回滚”与“旧式档案只登记根、不写凭证（该根不能作父包）”须同时成立。旧式档案能否编出新版包：**未测**（基线没有该版本编译器）。
3. 私有输入新版 `rsia.management_private_input.v2` 须进撤权清理的认可清单（`S/lifecycle.rs:4450` 一带只认旧版），否则与缺口 A 同类。
4. 输出契约定稿不得晚于运行时装配；排序调用在有自己的契约前保持关闭。
5. 模型投影评测器接线前，派发前认领检查与“零技能父包真实执行”必须齐备。
6. 栈深（实测，debug）：同一用例 `exploration_recovery_counting_v42` 基线在 1.75 MiB 溢出、默认 2 MiB 通过；叠开发进化链补丁后默认栈溢出、2.25 MiB 通过（[14](../a4-parent/evidence/14-stack-control.txt)）。二期须继续装箱，并把该目标放进默认栈回归，不能只靠调大测试栈。发布构建这条链**未测**。
7. 二期首个新增迁移须带一项比较预算表结构的 CI 测试，不一致则登记为不可退回内核。
8. 内核改动合入后、内核标签之前：在合并提交上用真实二进制重跑 restore-fallback 端到端脚本。
9. 离线补行命令合入前：补齐“无水位”记录的其余入口证据。巩固接线前：同样满足来源登记原则。
10. 开发通道启用操作合入前：定下启用期间会话轨迹的撤权范围（4.2）。
11. 血缘深度：A-3 退出前验 `optimization.step` 链，A-4 退出前验探索链（含加深步）；默认线程栈、调试与发布两种构建。不过先把逐代递归改为循环或装箱，不得靠调大栈；阶段退出仍不过则下调到实测通过的代数并登记，不低于该阶段验收所需。
12. 装配优化运行时的 PR 合并之前：修第 7 节登记为二期须修的清理缺口。

链路缺口归属（LC-06c 须全程用产品命令走完，才能关闭）：

| 阶段 | 项 |
|---|---|
| A-3 任务项 | 开发通道启用、停用与 `prepare` 接线；`rsia evolve setup`、`cycle`；开发候选作父包的授权；本步控制派生与观察门口径；模型投影评测器及派发前检查；开发快照对候选建边；血缘上限 |
| 仍属 H-2／A-2，不推迟 | 控制、编辑模板、改进器补丁、来源授权四个操作；优化运行时装配；开发根登记；开发候选在终态事务内暂存 |

### 6.2 升级后继续晋升、补写与换构建

| 事实 | 类型 |
|---|---|
| 宿主登记钉住权威程序摘要（`E/executor.rs` `observe_registered_process`），换构建启动即拒。因此“升级后由原管理员重发同一条空根命令补写凭证”做不到，改为服务端补写 | 拒绝为实测（集成侧，见表下 `variants-nb.txt`）；改法为裁定 |
| 继续晋升须新建宿主登记，以及引用它的新档案登记 | 裁定；与下面第二行的实测一致（新程序带旧宿主登记启动即被拒） |
| 同一 `profile_id` 冻到另一登记，旧发布立即失效，冻回也不恢复；只登记新供应商、不冻结，不影响旧发布 | 实测（集成侧，本目录没有复现），均在 `w7/kernel-evidence` 提交 `9c506a367d776a20f4d5bddaec7effaafa600e00` 的 `spikes/kernel-evidence/` 下：失效与“只登记不影响”见 `a0a-20/follow-up/review-refreeze-688fde4.txt`（v3 供应商登记；该次构建含尚未合入的 plan2:A0A-16、A0A-18、A0A-20 改动，不含这些改动时，激活后的首个发布在冻结前就因缺口 D 取不到，见同目录 `review-refreeze-8b65e08.txt`）；冻回不恢复见 `a0a-18/ruling-final.txt`（带 plan2:A0A-18 改动的构建，v1 供应商登记） |
| 换新 `profile_id`，旧发布继续送达：依次登记新宿主、新供应商、新资源计量，冻结新 `profile_id`，新建 EmptyRoot，再编译、暂存、签票、批准、激活，每一步之后旧发布都照常送达 | 实测（集成侧，本目录没有复现），范围见表下 |
| 新式（v3）供应商登记钉住 `E/formal_authority.rs` 整份源码摘要（`:9636`、`:9720`，送达路径 `:9047`→`:4252`）。该文件只多一行注释的构建，对其下发布的 `prepare` 与冻结运行读取都返回 `Conflict("provider source material does not recompute")`；旧式供应商的库照常。只改 `hosts.rs` 与存储层的构建，两种供应商都照常；同一构建对照照常。**二期只要改该文件就会碰到** | 现象：实测（集成侧，本目录没有复现）。裁定（plan2:A0A-20，内核标签之前修）：读历史只按登记自带的摘要核对，旧发布照常送达；登记、冻结档案、连接、正式派发（含走正式传输的优化派发）、签票、准备正式任务、开始执行都要求与现用构建一致，其中签票、准备正式任务、开始执行三处以前靠读取器连带拒绝，现各有明确检查。这是临时裁定，待复核。所以二期改了该文件后，要继续评测须重新登记宿主、供应商与资源计量，冻结新 `profile_id` 并新建 EmptyRoot；新 `profile_id` 须先写进新宿主登记的 system snapshot，否则冻结新 id 被拒，而冻结旧 id 会成功并使旧发布失效（实测，范围见表下） |
| 旧式（v1）供应商登记：同源、只改存储层、只改该文件注释三种换构建下旧发布都能送达（[c-reread](../cleanup-gaps/evidence/c-reread-other-build.txt)） | 实测；不可推广到新式登记 |

换新 `profile_id` 的实测在集成侧分支 `w7/kernel-evidence`，提交 `ef7109a8b94de3990f0578840e6f3df33b58a88a`，目录 `spikes/kernel-evidence/a0a-20/new-registration/`：两份库的逐步结果见 `newreg-nb.txt`、`newreg-kv.txt`（两份库都由别的构建写下、已有激活发布；只有前一份有旧冻结运行，照常可读），错误次序与边界情形见 `variants-nb.txt`、`extra-nb.txt`。范围：构建是合入全部修复的本地预览，以 root 运行，v3 供应商；编译、预算、签票走库接口，模型执行为模拟。

v3 那一行的原始输出在集成侧分支 `w7/kernel-evidence`，提交 `6b227c0f4b9a86b155555f99c92e69f4f733459f`，目录 `spikes/kernel-evidence/provider-source/`：`v3-a-formal-authority-comment.txt`、`v3-a-hosts-storage-comment.txt`、`v3-a-same.txt`。该组构建另带一处内核试验改动（让首个发布可取用），基线也与本记录不同。

### 6.3 A-3 前置

**以正式发布作下一代父包：暂不支持（plan2:D-124；拒绝时的 `details.reason` 以 `release_parent_unsupported` 为准，裁定）。** 放开前三处须一并修好；若一期内核选择直接拒绝，二期还须再放开。

| 前置 | 现象 | 类型 |
|---|---|---|
| 签发票据不收来源闭包里的 `formal_evaluation_v2`（`E/streaming_evaluator.rs:6247-6263`） | 父代为已批准发布的第二代拿不到正式评测（[second-release](../cleanup-gaps/evidence/second-release-d1-trial.txt)） | 实测 |
| 激活后复核读取（D2） | 父代为另一发布的发布，激活后不可送达与回滚 | 读码（裁定过程另有组件测试，本目录无复现） |
| 父包来源清不到（G） | 撤父包血缘来源，模型请求体残留 | 实测（二期原型） |

另：正式父包须有自己的撤权判定，开发态那一套不能照用（读码）。

**风险，须 owner 知悉：真题评分需要执行代码的能力，而基线明确关闭代码执行与沙箱**（读码）：`E/executor.rs:7` 代码执行常量为关闭，`:248-257` 生产构造的沙箱不可用，`:281-286` 执行代码一律返回错误；`E/startup_gate.rs:122`、`:191`（部署配置与启动行）；`E/curriculum_profiles.rs:44`、`:52`。这不只是补一份评分合同。

| 能否现成复用 | 代码里的情况（读码） |
|---|---|
| 执行沙箱 | **没有**。只有拒绝门（`E/capacity.rs:353-368`）；配置评测的临时工作区（`S/lib.rs:8847`）不是代码沙箱，且拒绝 root |
| 按题目仓库提交建工作树状态 | **没有** |
| 任务执行超时 | **没有**。现有超时只管模型请求与套接字读写（如 `E/formal_authority.rs:2883`）；预算层的超时只是账目状态 |

开发题数量也不够：现有生成器的开发用途题只有 42 道（`crates/evo-core/src/evaluation/config_precedence_generator.rs:104-113`），正式链所需超过此数，须新登记生成器版本。

## 7. 清理缺口与相关缺陷

先读[共同限定](../cleanup-gaps/evidence/README.md)：执行、计量与首批登记为测试模拟或直接写库。

**多数实测叠了试验产品补丁，不是纯基线**：A（只在建库时用，清理失败本身是在产品构建上测的）、B、C、E、F、附项，以及 6.3 首行的签票限制，都叠了 D1 的历史读取补丁；A 的“补认可后续清”、附项、B 与 E 的清理另叠对照补丁，B 的清法对照再叠各自的清理补丁。只有 D 没有改产品代码。各证据的首部写明了所用构建。

可达性口径：`formal_local_host` 不随发行物提供，但在源码里可自行编译；实测走得到登记到签票，走不到执行及以后（集成侧实测，本目录没有复现）。下表“自写宿主”指自写宿主程序直接调库；归档的清理缺口证据还把“手工改过主库属主的部署”算在内；集成侧在宿主账户所有的库副本上跑自带 `execute`，两种供应商仍都以拒绝告终（新式的走到了供应商套接字），这一途径没有被证实走得通。`rsia serve` 不装优化运行时（`apps/rsia/src/main.rs:294-302` 传 `None`），所以 G、H 用仓库自带程序走不到。

| 编号 | 现象 | 可达部署 | 类型与证据 | 处置 |
|---|---|---|---|---|
| A | 清理程序不认识正式评测产生的 4 种记录类型：作业以 `blocked_unknown_scope` 失败，排在后面的节点原样保留；已失败的旧作业要人工续清才会动 | 自写宿主 | 实测 [a](../cleanup-gaps/evidence/a-cleanup-four-types.txt)；补认可后手动续清可到完成 [a-old](../cleanup-gaps/evidence/a-old-job-large-and-internal.txt)（对照，非修法） | 裁定：停在失败是有意保留（作业不得谎报完成）；不得早于执行输出三路、停止后写入、正式侧来源表这几项单独放开 |
| B | 包记录、执行输出含正文而清不到；提前停止或作废后迟到的回执与输出也清不到，作业仍报完成 | 包记录：暂存后即可达（`formal_local_host` 能走到）；输出与回执：自写宿主 | 实测 [b](../cleanup-gaps/evidence/b-bundle-and-outputs-cleanup.txt)，无断言 | 裁定：编译包记录在内核标签之前修（plan2:A0A-19）；执行输出、停止后写入的回执与输出为一期已知限制。两种写法的实测事实：按正文字段连带清没有带来新的失败（走不到迟到回执那两类）；暂存时加依赖边会使先暂存的另一候选批准被拒 |
| C | 重发同一条空根命令覆盖主体动作记录，现任发布无法取用；重发、重启、回滚都不恢复；用新候选可重新晋升，旧的冻结运行仍读不到 | 已签票候选：`formal_local_host` 可达；已激活发布失效：自写宿主 | 实测 [resend](../cleanup-gaps/evidence/c-resend-recovery.txt)、[新候选](../cleanup-gaps/evidence/c-a-new-candidate-after-resend.txt)；备份恢复流程**未测**（[读码](../cleanup-gaps/evidence/c-restore-readcode.txt)） | 裁定：内核标签之前修（plan2:A0A-18）；待复核。试改后重发不再改动已有记录、发布照常取用（集成侧实测，`a0a-18/`） |
| D | 正式激活后的首个发布，用完整快照 `prepare` 报输入过期（`E/compiler.rs:602-626`） | 自写宿主 | 实测 [prepare](../cleanup-gaps/evidence/activated-prepare-main.txt)；旧式快照不走该比较为读码 | 首个发布部分（D1）裁定内核标签之前修（plan2:A0A-16）；试改后首个发布、第二个发布与回滚都能取用（集成侧实测，`a0a-16/`；两个发布的父包都是空根）。D2 的二期修法**待裁** |
| E | 正式调用预留的来源表漏掉候选来源时，作业报完成而请求与回复体残留；空表时派发被拒但请求体留库、清理失败 | 自写宿主（自带程序没有正式执行调用点） | 正式侧实测 [e](../cleanup-gaps/evidence/e-formal-call-sources.txt)，无断言；开发侧**未测** | 裁定：正式侧、开发侧均为一期已知限制；开发侧二期在装配 PR 合并前修 |
| F | 来源闭包含服务事实轨迹的候选，签票即拒 | 自带程序走不到：`record_service_facts`（`E/service.rs:704`）没有产品调用方（读码） | 组件级实测 [promotion](../cleanup-gaps/evidence/promotion-after-activation-d1-trial.txt) | 裁定：一期已知限制 |
| G | 优化侧模型请求只登记本批来源，请求体却含父技能正文 | 自行装配优化运行时的宿主 | 二期原型实测 [12](../a4-parent/evidence/12-revoke-cleanup.txt)；一期路径**未测** | 裁定：一期已知限制；二期在装配 PR 合并前修（写法亦已裁定） |
| H | 编译输入使用记录含搜索父包全文，加深场景清理根本走不到，作业仍报完成 | 探索加深步，或自装运行时且搜索父包不同于父包 | 二期原型实测 [13](../a4-parent/evidence/13-deepen-cleanup.txt)；正式通道为推断 | 裁定：一期已知限制；二期在装配 PR 合并前修（写法亦已裁定） |
| 附 | 清理后多种读取由明确拒绝变成 `Internal`（`E/release_store.rs:3450`） | 自写宿主 | 实测 [a-old](../cleanup-gaps/evidence/a-old-job-large-and-internal.txt) | 裁定：一期已知限制 |

表中 `a0a-16/`、`a0a-18/` 指集成侧分支 `w7/kernel-evidence` 提交 `6b227c0f4b9a86b155555f99c92e69f4f733459f` 的 `spikes/kernel-evidence/` 下同名目录；试改是单独的补丁，不是合入的修复。

内核标签之前要修的各项，修复在集成侧分支上。截至 `main` 的 `4922f69781ebfe46d203789ab0d0f20ea88ea542`，只有 plan2:A0A-15 的恢复脚本部分已合入，**其余均未合入**。分支头如下，本记录没有复验：

| 条目 | 分支 | 分支头 |
|---|---|---|
| plan2:A0A-15 可信库可带后续迁移（`restore_backup.py` 的放宽已随 `951ee9cbb3c0f6d2ac6f1af3eb37718809aede56` 合入；启动门禁、存储层与“连续无缺口”规则仍在分支上） | `w7/a0a-15-trusted-anchor` | `c7ec75e3ff12b1e1980e919af09a76d3e261e854` |
| plan2:A0A-16（D1） | `w7/kernel-active-release-prepare` | `dbcad43cae7d4975006d6e586f3db4ee1c55b064` |
| plan2:A0A-18（C） | `w7/kernel-repeat-registration` | `08d8c80ec6a919b3c9e3d93bc77c54dbba94a1dd` |
| plan2:A0A-19（B 的编译包记录） | `w7/kernel-cleanup-bundle` | `94a3b848bb19c00fb6b80023ac971f0126b79741` |
| plan2:A0A-20（6.2 节的供应商登记） | `w7/kernel-provider-source-history` | `b200ab21fe72d8b7a7fa9bd3285feb2cc071c8b4` |

另一条同类缺口（读码，未实测）：撤权影响经中间来源传到付费调用时，清理走到旧式预算调用引用只保留该引用（`S/lifecycle.rs:4206`），不清那次调用的请求体（请求体只按登记来源恰含被撤来源去找，`:2531`）。裁定：一期已知限制；二期在装配 PR 合并前修——走到引用节点时按计费范围与调用 id 清正文，找不到对应调用则作业报 `failed`（样板为新式引用的处理，`:4141-4170`）。

E 开发侧、G、H 与上一段这一条待复核。“装配 PR”指装配优化运行时的 PR。

## 8. 登记增量汇总

| 类别 | 内容 | 来源 |
|---|---|---|
| 管理操作 | 开发通道启用、停用两项 | dev-lineage |
| 记录 schema（清理、依赖、容量、恢复脚本、`docs/` 账本） | 开发态各记录、探索父授权；按裁定另有开发态包凭证、本步控制、私有输入新版 | dev-lineage、a4-parent、裁定 |
| 请求与错误码 | `optimization.step` 与 `exploration.step` 请求结构变化；按裁定新增若干错误码与上限表项（名称以规范写回为准） | a4-parent、裁定 |
| AM 条目 | 自报诊断两层拒收一条 | trace-supply |
| 常量与离线命令 | 0 级行摘要常量；补行加快照的离线命令 | missing-watermark、restore-fallback |
| 测试清单 | 各探路新增测试是否进清单与 CI（线程栈、非 root）未核对 | zero-skill-parent、missing-watermark |
| 无增量 | output-contract（模型侧结构若需机器可读定义另议）、restore-fallback 探路本身、zero-skill-parent | 各报告 |

以上均未实现，本轮没有改任何登记文件。

## 9. 未测清单与已知限制

**未测**
- 真实模型：plan2:A3-09、仅靠成功批能否改进、模型能否按定位结构作答。
- `rsia serve` 装配优化运行时的全链路；`rsia evolve`、`rsia capture`；来源授权与开发控制登记两项管理操作。
- 正式已批准发布作父包的开发链路、模型投影评测器、`Recover`、改进器世界、`meta.start`、离线重放打分、留出执行。
- 血缘深度与来源数上限附近的默认栈与耗时；多线程运行时栈需求；发布构建的探索链。
- 真实迁移与回填、新版备份恢复、离线快照工具、故障注入；C 的备份恢复。
- 出生行原型对其余测试目标的影响面；`ga18` 冷路径；正式权威在冷命名空间签发。收紧为缺行即拒时只跑了引擎包，只在收紧后失败的有 9 条（另有 1 条用例在一次收紧整跑中失败，原因未查明、未复现，不计入）；以 root 整跑时两边都失败的 73 条，换掉环境因素后两边都通过。
- 只走产品入口未发现“水位为空”的记录，但不等于不可能；直接调库可造出（扫到 13 处，均来自测试直接调库）。
- 撤权后导出与备份中的残留；macOS。
- 尚未定：WAL 未合并时由哪条离线命令做检查点。A-4 验收所需的血缘代数以规范修订稿为准。
- 直接撤一次会话的服务 run 时，同一会话的轨迹副本追不到（没有边；读码、未测，另行立项）。

**已知限制**

一期内核限制以集成侧的 `docs/known-limits.md` 为准（分支 `w7/readme-limits`，分支头 `1b1d40251478e9262ff86dbb13a85050453f482b`，截至 `main` 的 `4922f69` 尚未合入）；下面只列本记录用到的。
- 一期：任一撤权后现任发布须重新晋升；同内容候选不可重新暂存；无水位行的命名空间里受保护对象不参与恢复比较；宽容读取写下的记录在补行后失效（结果是拒绝）。
- 经济实验拒绝水位 0（`evo-core/src/replay_economics.rs:403`），从未撤权的命名空间不能登记经济实验；裁定随经济实验合同推到三期改。
- 一期：可信库比较不看预算表列名与空表新增列（见第 5 节首行）。
- `backup.create` 的备份以现役库作可信库恢复一律被拒（实测，现行行为）。
- 配置评测器拒绝 root，且失败发生在付费之后（实测）。
- 清理后空闲页与 WAL 里仍可搜到原文，台账已声明不在承诺内。
- 失败批二期恒空；会话轨迹来源恒为一个独立簇（有意的失败关闭）。
- 一期清理缺口（裁定登记为已知限制，见第 7 节）：执行输出与停止后写入的回执、输出；E、F、G、H；旧式预算调用引用；清理后读取报 `Internal`。
- 升级前由一期登记、来源偏窄的付费调用留在账本里，撤血缘来源仍清不到。
