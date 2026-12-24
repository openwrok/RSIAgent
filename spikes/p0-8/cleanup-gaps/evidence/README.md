# 四份证据的共同限定

本文件只作说明，不改动已归档的输出。引用下列任一证据时，请一并引用本文件。基线见各文件首行；`activated-prepare.txt` 首行写的是短号，全长为 `df5fc783d9df03d0ef5385b7b27ff0e0de2e5af6`。

| 文件 | SHA-256 | 夹具补丁 |
|---|---|---|
| `activated-prepare.txt` | `a0bf3c044ad483e2c5e5b1c161cb6942645ca2b276d06b06a1fae3e12a1ddf87` | `steps/activated-prepare.patch`（产品代码未改） |
| `activated-prepare-main.txt` | `5156c7e39ec50af78484db65646fd6a3f1c721162ec7e076ec51c39e99705c51` | 同上（产品代码未改） |
| `second-release-d1-trial.txt` | `2d4119bda774d76af177074ce004e2e9a274bb99478f576c90834b9526f95db6` | `steps/second-release-harness.patch`，另加试验补丁 `trial-d1-historical-reader.patch` 与只打印的 `trace-unsupported-dependency.patch` |
| `promotion-after-activation-d1-trial.txt` | `882ddfda10ff23e648fbe2b66409d5cca72b3be4b18c473a10770696f9671518` | 同上 |

## 哪些是真实的，哪些是模拟的

| 环节 | 怎么走的 |
|---|---|
| 暂存候选、批准、canary、激活、回滚、重发空根 | 真实操作口：`formal_local_host` 的授权进程加操作进程，操作进程以登记的 uid 运行，uid 与凭据核对是产品代码 |
| 评分、finalize | 真实的 `formal_local_host` 子进程 |
| 签发票据、开始执行、记执行回执、预算预留与结算、封账、`prepare`、冻结运行读取 | 在测试进程内直接调产品库函数，不经操作口 |
| 首批登记（宿主、主体集、供应商、计量、档案、空根）及其主体动作记录 | **由测试直接写入数据库**，不经操作口；动作记录的 `peer_pid` 为空 |
| 模型执行 | **模拟**：没有请求发出，回复、用量与执行捕获记录由测试构造，登记的宿主 uid 由测试填写 |
| 资源计量与整轮成本记录 | **模拟**：数值固定，由测试构造并写入 |

因此这些证据能说明的是：给定一份形状合规的评测记录，产品代码在签票、finalize、批准到激活、取用各步怎样判断。它们不能说明自带程序能否走完一次正式评测。集成侧另有实测：`formal_local_host` 走得到登记到签票，走不到执行及以后各步；本目录没有复现那次实测。
