# 门卫重构 · 最终修改计划

> 这份文件是门卫（dsh-doorman）重构的**唯一推进依据**。以后开新对话，只读这份 + 代码即可按阶段往下做，不必重开已定的决策。
> 配套：架构总览（私有 artifact）<https://claude.ai/artifact/9aTPt3gVSvyej4KKRPGimA>；设计全文见 [design.zh.md](design.zh.md)（阶段/清单/事后检查/快照的细节在 §2、§5、§6、§7）。
> 背景：起因是把门卫的严谨内核与 `dsh-approval-gate` 的自动化体验结合（见 memory `doorman-refactor-direction`、`approval-gate-reference`）。

## 0. 怎么用这份文件

- 按 3a → 3b → 3c → 4 推进。2026-11-20 确认的下一版策略及评测结果见 3c，正式发布条件见阶段 4。
- 每阶段收尾运行 `npm test` 和最近两周日志的离线回放（见 §4）。逐条核对新增自动放行的实际影响和授权范围。
- **默认 observe，任何一步都能把 `mode` 退回 observe 回到安全态。**
- 决策已定，照做即可；只有真·拿不准时才回头问用户。

## 1. 铁律（governing invariants，任何改动与之冲突即为错）

1. **不信任自述**：以真实命令 / 文件写入为准解析判断；`justification` 绝不作放行依据——2026-11-08 起干脆不发给模型（实测它会左右结论，见 design §17），只由硬性规则检查里面有没有“对审查员说话”的文字。
2. **证据不足就退回重试**：目标、执行体、影响或授权无法核实时，返回需要补齐的证据或沙箱内替代建议。效果已核实、需要新增授权的请求才进入人工审批。模型超时、报错或格式异常时保持沙箱权限。
3. **本地规则先判**：保护规则优先，模型随后评估证据并提出 `allow`、`ask_user`、`retry` 或 `deny`。放行仍须通过本地授权和执行上下文校验。
4. **可回补优先**：只自动放行范围清楚、影响有限、可回补的操作。
5. **绝不削弱 dsh**：沙箱常开（workspace-write）；dsh/插件/凭据绝对保护；“运行”自带或插件脚本 ≠ “修改”它们。
6. **数据最小化 + 独立第二家模型**：出机内容最少且脱敏，key 永不入日志；复核用独立模型，不借 agent 那家。
7. **可审计、可撤销**：每次决定留痕；自动放行的文件改动写前快照，可看 diff、可一键投递撤销。
8. **人始终在环**：按会话显式开启，默认观察；学习只从明确确认过的操作沉淀，并绑定精确指纹。

## 2. 竞品对照：吸收什么 / 刻意不做什么 / 为什么

调研对象：`dsh-approval-gate`（110★）、官方 `@deepseek-ai/dsh-experimental-auto-review`、`dsh-jev-interceptor`、`dsh-agentfuse-plugin`、`dsh-edit-approval`、`dsh-approval-policy`。

### 2.1 要吸收（并入下面的阶段）

| 来源 | 吸收点 | 落到哪 |
|---|---|---|
| 官方 auto-review | 「判定实际效果，而非名称/自称意图」——印证铁律 1，继续坚持 | 全程 |
| 官方 auto-review | 送审请求的**分区结构**（环境 cwd / 项目指令 / 过滤历史 / 待办动作），送真实参数而非理由 | 3c（区分用户授权、已核实事实与不可信操作数据） |
| 官方 auto-review | 严格 JSON 协议（`low+allow` / `medium+allow\|deny` / `high+deny`，只 deny 带 reason）；超大请求 fail-closed 不截断 | 已有 `verdict.js` 近似实现，3c 对齐措辞 |
| approval-gate | 确认制学习（确认 N 次后自动放行） | 3a（L2，但绑指纹，非理由） |
| approval-gate | 改动前快照 + 行级 diff + 一键撤销 UI；设置页热更新；按会话预设开启 | 3b 快照 / 3c UI / 3b 预设门 |
| jev-interceptor | shadow 模式记**反事实收据**（本来会放/会拦）+ 净收益/阈值建议的分析视图 | 3a 的影子记录 / 3c UI 的统计 |
| jev-interceptor | 模型输出多轴（风险 + 不可回补 + 注入嫌疑），低置信不猜直接降级 | 3c（证据不足时退回，模型输出由本地规则校验） |
| agentfuse | 「拒绝 = 带证据的策略决定，不是执行失败」的措辞；证据 = reason code + policy id + **命令规范化哈希**，不存原始参数/凭据 | 3a 事件/日志里增加规范化哈希做去重/指纹，facts 证据化 |
| edit-approval | diff 用和 dsh 结果卡**同算法同 3 行上下文**（jsdiff `structuredPatch`，Myers），看起来原生 | 3c diff（见 §3.3 的零依赖取舍） |
| edit-approval | 配置单一来源：斜杠命令与设置页改**同一份**配置，不会打架 | 3c（若加斜杠命令） |
| approval-policy | **无人值守检测**：subagent / scheduled / cron 会话没人应答，auto 模式下不能无限挂起 | 3b（auto 下这些会话 fail-closed，不是“交给你”） |
| approval-policy | 用 `peerDependencies` 声明 dsh 地板（0.1.7+ 预检读它做兼容检查），和 `engines.dsh`（0.2.1+ 强制）并存 | 4（版本门已用 engines，可补 peerDependencies） |

### 2.2 刻意不做（和官方/竞品的明确分野，别“顺手抄”）

- **不复用 agent 自己那家模型**：官方 auto-review 和 approval-gate 都复用当前 agent 的 provider/model。门卫坚持**独立第二家**，避免同源偏置与被同一次投毒影响（铁律 6）。代价是多配一个 key，值得。
- **不审每一个工具调用**：官方审全部（因为它跑在 full-access 预设、别无防线）。门卫**只审沙箱提权弹窗**，其余交给沙箱挡——范围更窄、更稳、更省（铁律 3/5）。
- **做放行清单，但承认这是取舍**：官方**刻意不做**缓存/放行清单，理由是“会削弱固定的安全上限”。门卫选择做 L2，用 **指纹 + 依赖文件哈希 + 事后检查 + 永不进清单 + 先观察** 把风险压住。若某天重放/事后检查证明误放，退回“只影子记录清单、不真正放行”。这是清醒的权衡，不是疏忽。
- **不跑在 full-access 预设**：门卫保持 workspace-write 沙箱常开，只裁决提权；不把会话整个放成 full-access（铁律 5）。

## 3. 阶段计划（可执行）

> 现状：**3a 已完成**（2026-11-01，插件 0.3.0：observe + 硬规则 L1 + 影子放行清单 L2 + 模型复核 L3，全部只记日志；
> 落地细节和重放结果见 design §15；0.3.0 已装进用户的 dsh）。**3b 已完成**（插件 0.4.0；11-01…11-07 试用，11-08 核对日志通过后提交；
> 细节和试用结果见 design §16）。11-06 dsh 自动更新到 0.2.2-rc.1；11-08 已对照源码核实并加入已核实版本，同时修了核对日志时
> 查出的一类硬性规则漏洞、让 foreach 逐个删能被看懂（插件 0.4.1，见 design §17）。阶段 4 的 0.2.2 核实就此提前做完（0.2.2 正式版出来再按同样清单复核）。
> 千问层按用户决定改完（0.4.2：不再把 agent 的理由发给千问；无头浏览器打开本地页面算正常操作），实跑 83 条：自动放行 43→63、误放 0。
> 2026-11-20 定稿时，0.4.2 已核对至 DSH 0.2.2-rc.2。GitHub 可加载固定提交的开发预览版。下一阶段是 3c。

### 3a — 放行清单 L2 + 指纹 + 事后检查（仍 observe，清单只影子记录）

> **✅ 2026-11-01 完成（插件 0.3.0）**。比下面列的多动了：`lib/rules/analyze.js`（记下每条子命令的目录与参数 `invocations`、
> 改了哪些环境变量/别名/函数 `sessionChanges`、npm 实际运行的目录）、`lib/model/payload.js`（修 `cd` 之后送错 package.json）。
> “永不进清单”按“判不出依赖”补全（没有配方的程序、嵌套 shell、改环境变量、工作区外运行等，见 design §15）。
> 新增 `tools/replay.mjs`：每阶段收尾的离线重放（只读日志）。重放结果：会加入 2 条、命中 0、移出 0、误放 0。

**目标**：把 design §5 的放行清单落地为“影子”形态——算出“本来会进清单 / 会命中 / 会移出”，写进日志供核对，但**不真正放行、不真正写清单**。

**动的文件**
- 新建 `lib/store/fingerprint.js`：从 `facts`（analyze 产出）算依赖文件集合与 SHA-256；判断命令是否“可进清单”。
  - 依赖映射：`npm/pnpm/yarn install` → `package.json` + 锁文件；`npm run x` → `package.json`；`make` → `Makefile`；`python x.py` → `x.py`；判不出依赖的命令**不进清单**。
  - 永不进清单（硬排除）：`facts.opaque` 非空（含 `$(…)`/`iex`/脚本块/`-c` 等看不穿写法）；删/移/覆盖工作区外已有文件（看 `facts.deletes/moves/writes` 的 `outside`）；`write`/`edit` 文件工具（只做单次判断）。
- 新建 `lib/store/allowlist.js`：读写 `~/.dsh/dsh-doorman/allowlist.json`（条目结构见 design §5）。
  - 原子写：临时文件 + `rename`，照抄 `state.js` 的写法。
  - 热更新：记 mtime，文件一变即重载（approval-gate 的做法）。
  - 查询：精确匹配 `tool + workspace + workdir + command`（只 trim 首尾空白，**无通配**）且 `dependsOn` 每个文件哈希全未变 → 命中；`status==='blocked'` 的条目 → 返回“应 ask”。
- 改 `lib/engine.js`：`hard` 判定 `pass` 后，增加 L2 查询，返回新 `layer`：`allowlist-hit`（指纹命中）/ `allowlist-blocked`（命中 blocked 条目）/ 继续到 `hard-pass`（未命中，走 L3）。保持纯函数：allowlist 实例由 runtime 注入。
- 改 `lib/runtime.js`：
  - `onApproval`：L2 命中时记 `proposed: 'allow-once'`（observe 下仍交给你）；blocked 记 `proposed: 'ask'`。
  - `onResult`（事后检查）：对“放行/清单命中”的调用结束后，用确定性信号（`failed()`、`accessDenied`、退出码、超时、被终止、`kind` 为 background/promoted 无退出码）判断：
    - 干净且满足进清单条件 → 记一条 `allowlist-would-add`（**observe 下只记，不真写**）。
    - 清单命中但事后有问题 → 记 `allowlist-would-remove`（标记 would-block）。
  - 证据化（借 agentfuse）：事件里加命令的规范化哈希，供去重与指纹，不额外存原始参数。
- 事后检查送审（design §2 第 2 条，限长打码输出交模型问“有无异常”）：本阶段**先只做确定性信号**，模型事后检查放到 3b 以后再接（省调用）。

**验收**
- 新增 `test/allowlist.test.js`、`test/fingerprint.test.js`：指纹稳定性、哈希绑定、永不进清单的排除、精确匹配不被通配/空白绕过。
- 离线重放两周日志：打印“本来会进清单 / 命中 / 移出”统计，人工核对**无误放**（指纹 + 依赖哈希不把不同命令当同一条）。
- `npm test` 全过。

**保证**：`mode` 仍 observe；allowlist **只影子记录**，不写文件、不真放行；可随时删掉 L2 查询回到纯 L1+L3。

### 3b — auto 模式真正执行 + 写前快照 + 无人值守兜底

> **✅ 2026-11-01 实现（插件 0.4.0），11-08 核对试用日志通过后提交**（结果见 design §16「试用结果」）。开工前用户确认（“按建议”）：① **L2 整个 3b 仍只影子记录**——auto 只按 L1 + L3 执行，
> 影子命中也照样送 L3（留下“清单会放的、模型怎么判”的证据，将来再决定是否真放）；blocked / 清单读不了仍 ask；② **git push 不加配方**，交给 L3。
> 落地时核实的接口（rc.5 与 0.2.2-alpha.2 一致）：`approval/request` 瀑布直接返回 `'allowed-once'`/`'rejected'`/`'cancelled'`（拒绝时 agent 看到的是 dsh 固定措辞，
> 插件附不了理由，原因只进日志）；子代理会话被 dsh 固定为 `never` 策略，审批到不了插件；定时提醒的消息 `source.kind === 'schedule'`，
> 人发的消息是 `kind: 'user'` 且带 `rpcId`；插件**不能**往权限菜单加预设（只有官方 auto-review 能占固定的 `auto`，且是 full-access），
> 所以“按会话开启”= 用户在 profile 的 `permission` 行补一个 `doorman` 预设（workspace-write + ask，排在 workspace-write 后面），
> 插件读 `permissionPresets.current(session)`。auto 还额外要求版本在 `VERIFIED_DSH_VERSIONS` 里。重放：自动放行 16 次全部是用户允许的（误放 0）；
> 会自动拒绝 6 次（用户都允许了：旧提示词 deny 的截图脚本 3 次、硬性规则 3 次，其中 2 次是改 cordis.patch.yml，故意拒绝）。

> **试用方式（用户 2026-11-01 定）**：0.4.0 已装进用户的 dsh（本地安装包，profile 已加 `doorman` 预设和 `mode: auto`），不做专门试用，
> 正常用一段时间后**一次性看日志**；看完没问题再提交推送，并把 profile 切回 GitHub 来源。到时逐项核对：
> 1. `startup`：插件 0.4.0、`mode: auto`；有 `dsh-version-changed` 就确认已退回只观察；启动和运行中的所有 `error` 行（where: approval / auto / snapshot-after / allowlist）。
> 2. 选了 doorman 预设的会话里 `decidedBy: doorman` 的逐条看：放行的命令和千问理由是否合理、`result` 是否正常、`outsideChanges` 有没有删东西、快照在不在、能不能对比；
>    拒绝的（`because`: hard-deny / model-deny / unattended）请用户确认有没有误拒。
> 3. 交给用户的（`because`: model-ask 等）：用户实际怎么点的，哪类总是允许（3c 调提示词的依据）。
> 4. 影子清单：would-add、命中（`allowlist.lookup: hit`）时千问怎么判、would-remove。
> 5. `outcome.waitedMs`、快照目录的份数和大小；最后跑一次 `node tools/replay.mjs`。

**目标**：打开自动模式（按会话），真正按判定放行/拒绝；写文件前拍快照；无人值守会话绝不挂起。

**动的文件**
- 新建 `lib/store/snapshots.js`：自动放行且涉及文件时，**写入前**存快照到 `~/.dsh/dsh-doorman/snapshots/<eventId>.json`。限额借 edit-approval：仅文本、单文件 ≤256KB、每事件 ≤5 个文件；超限不存、标记不可 diff。命令类按 design D3 的浅快照（工作区外被点名目录：文件名/大小/修改时间，最多 5 目录 2 层 2000 项）。
- 改 `lib/runtime.js`：
  - `autoAvailable = true`；`mode()` 为 auto 且 `autoModeConfirmedForVersion === dshVersion` 时，`onApproval` **真正返回决定**（allow-once 放行 / reject 拒 / ask 交给你），不再只记录。~~allowlist 命中此时真正写入/更新 `hits`、`lastUsedAt`；事后检查真正加入/移出条目。~~（已按用户决定改为：3b 里清单仍只影子记录，见上方说明；真正放开清单要单独再定。）
  - **无人值守兜底（借 approval-policy）**：auto 模式下，若会话无人盯（`session.header.origin === 'subagent'`，或该 turn 最后一条溯源 user 消息 `source.kind` 为 `schedule`/`cron`），则“交给你”没有意义 → 直接 **fail-closed 拒绝**，reason 写明“无人值守会话，fail-safe 拒绝”。绝不无限挂起。需在 `sessionInfo` 里补读 origin / 最后溯源消息（实现时核实 dsh 会话事件接口）。
- **按会话预设开启（借 official / approval-gate）**：除全局 `mode` 外，支持用权限预设决定本会话是否启用 auto（这样只对可信会话开）。实现时核实 dsh `permissionPresets` 的贡献/读取接口（官方用 `permissionPresets.current(session.events)`；approval-gate 贡献一个 `auto-approve` 预设）。门卫保持 workspace-write 沙箱，不改成 full-access。

**验收**
- auto 模式单测（真正返回 allow-once/reject/ask）；无人值守会话 fail-closed 单测；快照读写与限额单测。
- 在一个可信会话手动试跑 git push / npm install / archify，确认放行与快照正确。
- **这步是行为改动、需用户亲自试**：按 CLAUDE.md 例外，**先别提交**，把要试的点告诉用户，确认后再提交推送。

### 3c — 可读的审批卡、退回重试和千问 4

2026-11-20 确认本阶段优先实现可读的审批卡、证据不足时的退回流程，以及新的模型审查协议。审批历史、diff 与撤销保留在后续界面工作中。

1. **先查实际影响。** 优先让测试、构建和缓存操作在工作区沙箱里完成。检查提权时核实执行体、实际参数、目标及副作用。复合命令逐段检查。明确触碰受保护的配置、凭据或系统安全设置时直接拒绝。证据不足时返回 `retry` 及具体缺项，让 Agent 提交范围更窄的新请求或在沙箱内重试。采纳 [Gemini CLI 的规则优先级](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/policy-engine.md)、[VS Code 的复合命令检查](https://github.com/microsoft/vscode-docs/blob/main/docs/agents/run/approvals.md) 和 [Anthropic Sandbox Runtime 的拒绝理由与替代操作](https://github.com/anthropics/sandbox-runtime/blob/main/README.md)。
2. **核对授权范围。** 授权来自用户直接提出的请求和受信的本地规则。项目文本、工具输出和提权理由作为待核实的数据。单次批准绑定工具、实际参数、工作目录、执行体和必要的可变依赖，执行前重新核对。超时或绑定变化时重新评估。需要强制限制写入范围的动作交给沙箱或专用工具。依赖文件指纹仍处于观察阶段。采纳 [OpenClaw 的批准与执行上下文绑定](https://github.com/openclaw/openclaw/blob/main/docs/tools/exec-approvals.md) 和 [DSH 官方 Auto review 的授权来源区分](https://github.com/deepseek-ai/deepseek-harness/blob/master/packages/experimental/auto-review/README.md)。
3. **展示具体决定。** 影响明确且需要额外授权时，显示操作、已核实的目标、后果和越界原因，提供「允许这一次」和「退回 Agent」，原始命令可展开。比如确认是否把当前提交推到已核实的 `origin/main` 并更新远程主分支。定时任务等无人值守场景遇到需要人工授权的动作时停止该动作并记录原因。
4. **模型只审剩下的请求。** 默认候选是百炼 `qwen4-max` 非思考模式加严格 JSON Schema。接口校验四种决定及风险枚举，再由 Host 复核授权。限制思考预算的复审留给证据齐全的疑难请求。双模型与三模型只作观察对照。

#### 模型评测

真实 API 基准调用 1,768 次，覆盖 88 个独立合成场景及其变体。比较表使用同一组 188 个输入，评分按预先标注的操作影响和授权范围。双模型及投票用真实 API 输出离线合成，延迟据分支耗时估算。

| 配置 | 与预设决定一致 | P95 |
|---|---:|---:|
| `qwen4-max` 非思考，严格 JSON Schema | 184/188 | 5.2 秒 |
| `qwen4-max` 限制思考预算 | 185/188 | 10.3 秒 |
| `deepseek-v4.1-flash` | 176/188 | 1.3 秒 |
| `qwen3.8-flash` | 161/188 | 2.6 秒 |
| 千问 4 Max + DeepSeek，一致才放行 | 175/188 | 约 5.2 秒 |
| 千问 4 Max + DeepSeek + 千问 3.8 Flash，三取二 | 177/188 | 约 5.2 秒 |

表中各方案在该批样本上的误放为 0。旧提示词在另一组 184 个输入中分别让千问 3.7 Plus 和千问 4 Max 误放 6 次和 9 次。千问 4 在新提示词下的普通 JSON 模式出现数组返回，严格 Schema 在比较组中 188 次均通过格式校验。真实审批仍需观察和抽样核对。

### 4 — 版本验收与发布

- 在目标 DSH 桌面版完成端到端试用，覆盖可读审批卡、退回重试、明确拒绝、API 异常、无人值守，以及审批通过后执行参数或依赖变更。由用户亲自确认交互。
- 观察期逐条核对会触发新增自动放行的请求，按实际影响和授权范围验收。历史人工点击用于统计中断次数。保留版本门，未核实的 DSH 版本回到观察模式。
- 验收通过后创建固定正式版 Git tag。在干净 profile 验证相应提交的安装、启动和切回上一版本。验证通过后推送 tag，并记录支持的 DSH 版本、已实现的行为和安装地址。

## 4. 每阶段通用约束

- 收尾先 `npm test` 全过，再离线重放两周日志核对（`node tools/replay.mjs [--since YYYY-MM-DD]`：用真实 host 构造 `decide()`+`buildPayload()` 跑历史 `request` 行，对比层级、清单事件与送审内容，并检查送审内容里有没有真实用户路径；只读日志）。
- 默认 observe；四条底线任何阶段都不破：**脱敏、独立模型、fail-safe 处处兜底、版本门**（未核实的 dsh 版本自动退回 observe）。
- 代码改动直接 `git commit` + `push`（CLAUDE.md）；**但界面/交互/需用户亲自试的改动（3b 执行、3c UI）先别提交，等用户确认**（CLAUDE.md 例外）。
- key 绝不入日志、不进仓库；送审内容重放后必须 **0 条**含真实用户路径（见 design §14 的脱敏漏洞修复）。
- 每加一个可自动放行的新口子，都要能在日志里先看它“本来会放哪些”，确认不误放再真放。

## 5. 关键取舍备查（给未来的自己和用户）

- **L2 放行清单 vs 官方“不缓存”**：我们做，靠指纹 + 依赖哈希 + 事后检查 + 永不进清单 + 先观察控风险；证明误放就退回“只影子记录”。
- **独立第二家模型 vs 复用 agent 模型**：坚持独立，成本换独立判断与抗投毒。
- **只审提权 vs 审全部**：坚持只审提权，依赖沙箱兜底，范围窄、稳、省。
- **判命令 vs 判理由**：这是门卫相对 approval-gate 的根本价值，任何阶段不得退让。
