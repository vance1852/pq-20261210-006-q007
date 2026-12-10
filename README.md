# Airbench 台架二进制取证

Airbench 为地面台架的处理器采样提供离线复核。它把已登记的 ELF 构建与运行时可执行映射关联，解释每个阶段观察到的函数和证据缺口，并保留可重放的案件修订。台架采集程序由使用者提供。本仓库的自主协作程序仅加载自建库，从自己的进程读取映射，并为离线验收提供真实地址。样本权重用于构造可核对的对比工况。

## 运行

使用 Linux x86_64、Node.js 24.22.2 和 npm 11.19.1。生产入口只依赖 Node.js 内置模块。测试和验收还使用实验室镜像中预装的 Clang 14.0.6 及链接器编译合成夹具。

```sh
npm test
npm run build
npm run acceptance
npm run bench:check
node bin/airbench.js --help
```

日常操作先通过 `register` 登记自有 ELF，并将返回的 SHA-256 填入捕获的映射记录。用 `commit` 提交已封存的捕获及阶段策略，新案件的预期修订号填 0。二进制补齐后可以同一捕获重新提交，预期修订号填当前修订。相同输入、策略与归因结果的重试返回同一收据。竞争写入者以同一修订开始时，不同内容最多有一份成为下一版。修订沿用该案件最初的运行号及发行版号。

`show` 查看复核结论，`inspect` 查看函数身份、来源与证据实例。对某一修订，`trace` 按捕获序号查看至多 128 条记录、窗口前后的映射状态及窗口内采样的完整归因解释。序号从 1 开始，首尾均包含。`replay` 用该版原始捕获、策略和当时的可用构建逐字节校验归因与复核结果。`compare` 需要给出两个案件各自的确定修订号。`history` 返回收据链。

### 符号查询资料与跨工位交接

`register` 在登记 ELF 时会顺带生成一份紧凑的**符号查询资料**（`objects/index/<index-sha256>`，容器魔数 `AIRBIDX1`，内含与 `inspectElf` 完全同语义的扁平区间表、规范函数名表、加载段元数据和表体指纹 `tableSha256`），并把“镜像 SHA-256 → 资料摘要”的绑定写入案件库根目录的 `symbol-materials.json`（原子改名更新，跨进程累积）。也可以随时用 `prepare [CASE] [REVISION]` 为全部已登记 ELF、或仅为某修订捕获引用的镜像重建资料；准备工作是一次性的前置成本，归档与重放只做二分查询。

```sh
node bin/airbench.js --vault VAULT prepare            # 全部已登记镜像
node bin/airbench.js --vault VAULT prepare CASE 2     # 仅某修订引用的镜像
node bin/airbench.js --vault A handover CASE BUNDLE_DIR [REVISION]
node bin/airbench.js --vault B receive BUNDLE_DIR
node bin/airbench.js --vault B audit CASE [REVISION] [REPORT_FILE]
```

`handover` 把案件的**整条修订链**收据、各修订引用的捕获/策略/结果对象、捕获映射引用的全部原始 ELF、对应符号资料以及 `HANDOVER.json` 清单（每个文件的角色、字节数与 SHA-256）打包成一个可拷走的目录；当时缺失的原始 ELF 记入 `missingImages`，不会伪造。`receive` 在接收工位逐个核对清单指纹与路径安全性，导入对象并复验收据链，然后用该修订自带的 `sources` 可用性钉选重放焦点修订（旧修订中“镜像缺失”的结论由钉选固定，资料后补不会改写），并对每份资料执行 `verifyIndexAgainstElf`：从随案原始 ELF 重新解析、重算表指纹，判定 `verified`、`wrong-build`（资料绑定到另一镜像）、`incomplete`（表与完整解析不一致）、`missing-index`、`missing-original-elf` 或 `malformed-index`。

`audit` 对一个固定修订输出独立的交接报告：`recorded` 层是该修订封存报告与钉选重放所确立的当时归属（含每个帧的原因），`verification` 层把每个帧的当前证据来源独立标注为三类之一——`case-confirmed-material`（随案资料经原件与收据核对一致且实际由资料路径给出）、`re-derived-from-original-elf`（资料缺失/异构建/不完整，或未经资料路径，改由随案原始 ELF 重新得到证据）、`unverifiable`（映射时序缺口或原件与资料均不可用）；同时给出 `newlyResolvableAfterArchive`（归档后才补齐证据的帧，只作说明，绝不回写旧修订）、阶段汇总 `phaseSummaries` 与全部结构性事件的序号依据 `inventoryBasis`（snapshot/map/unmap/gap/begin/end/seal）。报告可写入 `REPORT_FILE`， stdout 则返回精简摘要。接收工位据此既能得到正确函数，也能说清证据究竟来自随案确认资料、原件重算还是无法复核；原有的单机案件仍可用 `show`/`inspect`/`replay`/`trace` 直接查询。

### 大规模轮转工况与资源预算

`样品` 工况脚本 `samples/large-workload.js` 按现场典型规模生成 36 个各含约 16000 个已定义函数的自有 ELF，以及 288 次观察（36 部件 × 8 轮）；`samples/benchmark.js` 构造两份采样多重集与映像集合完全相同、仅事件顺序不同的捕获（顺部件连续 vs 依次轮转），分别在独立 CLI 子进程中以 `node --max-old-space-size=128` 执行 `commit`，测量归因耗时比、子进程峰值 RSS（`/proc/<pid>/status` VmHWM）与两份归因指纹一致性；`npm run bench:check` 在轮转/连续耗时比 > 3、RSS > 256 MiB 或归因不一致时以非零码失败。优化要点：紧凑类型数组区间表替代每镜像的符号对象图与边界排序、目录级 LRU 紧凑索引缓存（默认预算 96 MiB / 128 项）与每次归因的按摘要备忘，使轮转不再因 12 镜像缓存淘汰而反复整文件读取、SHA 校验和全量解析；事件仍严格按捕获序号顺序驱动映射时序，提速不依赖任何事先重排。

案件目录应位于本地支持原子硬链接的文件系统并由实验室限制访问。回执与对象指纹可检出部分篡改和丢失。需要抵抗设备所有者改写整套案件时，应另行保管可信收据指纹。捕获含运行时地址，证据目录只供获授权的本地工程人员访问。

## 捕获格式

输入为 UTF-8 NDJSON，每行一条记录，包含末尾换行。捕获限制为 24 MiB、50,000 条事件、每行 64 KiB。首行为 `capture`，字段如下。

| 字段 | 含义 |
| --- | --- |
| `schema` | 版本 1 |
| `run`、`release` | 运行标识和发行版标识 |
| `rig`、`workload` | 台架和负载标识 |
| `arch` | `x86_64` 或 `aarch64` |
| `pageSize` | 捕获端页大小，可为 4096、16384 或 65536 字节 |
| `periodNs` | 标称采样周期，纳秒 |
| `phases` | 按顺序列出的 `{id, profile}`，阶段 ID 唯一，profile 表示可供对比的具体工况 |

事件包含 `kind` 和从 1 连续递增的 `seq`，其余字段由记录类型决定。

| 类型 | 附加字段及约定 |
| --- | --- |
| `begin`、`end` | `phase`。每个阶段按声明顺序有一对边界，阶段之间不重叠 |
| `snapshot` | `mappings`。当前所有可执行映射，至多 256 项 |
| `map` | `mapping`。新增区间不得与仍活跃的区间重叠 |
| `unmap` | `id`。从当前清单移除映射，可在移除后重用 ID 与地址 |
| `sample` | `weight` 是代表的样本数量，1 到 10000。 `frames` 含 1 到 16 个 `{pc, role}`，首帧角色为 `pc`，其余为 `return` |
| `gap` | `lostSamples`。记录已知丢失样本数量，阶段外为 0。清除不再可信的映射，后续显式加载可证明单个区间，完整快照恢复整体清单 |
| `seal` | `samples`、`lostSamples` 分别与整份捕获已见和丢失权重一致。封存后不可追加 |

映射字段为 `id`、`start`、`end`、`offset`、`image`。地址和文件偏移用规范小写十六进制字符串，映射首尾和偏移按页对齐，结束地址不含在区间中。映射中的 `image` 为完整 ELF 字节的 SHA-256。归因支持所列架构的小端 ELF64 可执行文件和共享对象。可执行文件段决定可归因的文件页内范围，内存填充和无尺寸函数会保留为未归因。返回地址查询其前一字节，原始地址与查询地址都可复查。输入中的库从不加载到取证进程。运行或构建标识及 GNU Build ID 均保留独立语义。

## 复核策略与比较

策略是版本 1 的 JSON 对象，字段为 `schema`、`id` 和 `phases`。每个阶段规则用 `phase` 对应捕获阶段，带最小采样权重 `minObserved`、最高丢失比率 `maxLostBp`、最高未归因叶子比率 `maxUnknownBp`、最低完整栈比率 `minCompleteStackBp`，以及被关注的函数列表 `watch`。每个关注项包含 `symbol`、`maxShareBp` 和 `maxIncreaseBp`。比率以基点表示，1 个基点等于 0.01 个百分点。

丢失率以观测加丢失为基数。未归因叶子率和完整栈率以观测为基数。函数占比的最低值只计已归因的权重，最高值还考虑其余未归因和丢失样本均可能属于该函数。同名而有多个已观测函数身份时，该关注项出现歧义。覆盖不足或关注占比不确定时结论为 `hold`。证据充足且可证明超限时为 `fail`。阶段全部通过时才给案件 `pass`。比较需要不同运行、不同发行版与相同的台架、负载、架构、页大小、采样周期、阶段顺序和策略文件字节。具体阶段还要求相同工况及可以使用的复核证据。版本差值以各自的观察与丢失权重计算范围，只有整个范围都超过阈值才判为回归。

## 代码组织

`capture` 负责格式与映射时序，`images` 负责构建身份和 ELF 地址信息（`elf.js` 解析；`index.js` 是紧凑符号查询资料的构建、二进制编解码与原件核对；`catalog.js` 负责内容寻址对象、资料注册表、有界索引缓存与归因视图），`resolve` 将真实地址映射成可检查的函数证据（`attribution.js` 聚合归因，`trace.js` 窗口解释，`ledger.js` 全量帧台账与结构序号依据），`review` 根据证据决定运行和版本对比状态，`vault` 保存原始输入和可验证修订（`cases.js` 案件修订与重放，`files.js` 内容寻址/原子发布，`materials.js` 资料准备与核对，`handover.js` 交接打包、接收校验与三源审计）。`samples` 含原生夹具编译、合成 ELF、验收脚本与大规模轮转基准；`tests` 分别检查各处业务决定、同一条记录在中断、补档和回放前后的观察差异，以及紧凑索引等价性、交接证据来源与规模顺序一致性。
