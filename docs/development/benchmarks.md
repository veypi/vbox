# vbox 能力性能基准（bench 模块）设计

状态：2026-12-17，P0/P1 及 P2 egress/compare 已实现，固定参考机版本基线待发版。本文不改变任何现行契约；现行契约见根目录
`README.md`，未完成工作见 [todo.md](todo.md)。

## 1. 目标与非目标

目标：

- 用**公开 API** 评估 vbox 各项能力的性能：规则编译、规范化、纯判定、网络预检、进程落地、出站代理、进程托管。
- 给开发期回归提供统一入口与**同机、同环境下**的可比数字：一份能力清单（维度 → 用例 → 固定 workload → 正确性断言）。
- 统一报告：Go benchmark 原始文本 + JSON（机器可比）+ Markdown 表格（人读），保留原始样本与环境指纹（含沙箱后端）。
- 基线只在固定参考机上形成，**每个版本入库一次**，按平台与参考机 profile 分文件；发版时由维护者决定，日常改动不更新基线、不 bump 版本号。

固定 workload 只保证工作量一致，**不代表不同机器、OS、Go 版本或后端的绝对耗时可以直接比较**。

非目标（本期明确不做）：

- 不做 CI 回归闸门，不做阈值阻断；对比结果只提示。
- 不做可嵌入的评分 API——那是 aic 侧联合基准的事，见 §9。
- 不改变任何 vbox 语义：不新增 fallback、不放宽 fail-closed、不加隐式优先级、不动 `level + 原表序`。
- 不向根模块加依赖：根模块依赖只有 `golang.org/x/sys`，第三方仍可直接 `go get`。
- 不发布、不打 tag：`bench/` 是不发布目录。
- 不用 bench 数字替代实机验收：跨 `GOOS` 编译或 `go vet` 不等于沙箱行为通过。

## 2. 形态与边界

独立 Go module，不进库本体：

- 路径 `bench/`，`module github.com/veypi/vbox/bench`，`go 1.26.0`。
- `require github.com/veypi/vbox` + `replace github.com/veypi/vbox => ../`（in-tree 开发用；`replace` 不会到达消费者）。
- 依赖只有 stdlib 与根模块；benchstat 之类统计工具通过 `go run golang.org/x/perf/cmd/benchstat@<pin>` **外部调用**，不写进 `bench/go.mod`。
- 在更大的 Go workspace 里跑时用 `GOWORK=off`。

只用公开 API：

- 规则模型与判定：`Rule` / `Effect` / `Class` / `FileOp` / `Decision` / `FSRuleSet`（`NewFSRuleSet`、`Match`、`MatchNoFollow`、`MatchPath`、`Resolve`）、`MatchPattern`、`ParseFSRule`、`ValidateFSRules`、`CompileFSRules`、`ParseEffect`。
- 规范化：`Canonical`、`CanonicalNoFollow`、`CanonicalPattern`、`DualForms`、`DualList`、`ExpandVars`、`JoinPattern`、`DedupClean`、`HostPathToOS`。
- 网络：`Entry`、`NetRule`、`NetRuleSet`（`Match`、`Resolve`）、`EntryMatch`、`ParseEntry`、`ParseRuleEntry`、`ParseNetRule`、`ParseTargetRule`、`ValidateEntries`、`ValidateTargetRules`、`NormalizeHost`、`CanonicalNetHost`、`CheckNetPolicy`、`NetCaps`、`NetRowLanding`、`ValidateUpstreamProxy`。
- 进程与平台：`Policy`、`Cmd`、`Command` / `CommandContext`、`Manager`（`NewManager`、`Command` / `CommandContext`、`SetStateDir`、`SetNoSandbox`、`SetLogf`、`Close`）、`ScrubEnv`、`CheckFSGrantTarget`。

内部路径（`compileNetPlan`、`planConfined`、deny 覆盖缓存、`resourceCache`、egress endpoint / dial 内部）**无法从外部 module 触达**，分两条路处理：

- 间接覆盖：`CheckNetPolicy` 复用 `compileNetPlan` 与 `NetCaps` 投影；`Cmd.Run` 覆盖 `planConfined`、缓存命中与未命中、endpoint 建立与回收。间接覆盖只说明执行经过这些路径，**不把 `Cmd.Run` 总耗时直接归因于某一个内部阶段**。
- 白盒微基准：需要直接测内部结构（缓存 key 编码、单飞、tunnel 配额、deny 遍历）的部分，作为根包内 `*_bench_test.go`（stdlib-only，不改根 `go.mod`），只在根目录 `go test -bench` 使用，**不进 bench 报告**。

## 3. 目录布局

```
bench/
  go.mod  go.sum  README.md
  suite.go          能力清单注册：Case{Group, Name, Noise, Requires, BenchTime, ColdProcess, Fn func(*testing.B)}
  fixtures.go       确定性规则表与路径生成器（固定规模、无随机、无时间依赖）
  guards.go         预检断言、计时循环内的轻量 guard 与结果 sink
  hostenv.go        宿主能力探测（真实沙箱、POSIX shell / cmd.exe、符号链接、loopback）与 skip 原因
  helper_test.go    由 exec.Cmd / vbox.Cmd 启动的子进程 helper 入口；不参与父进程计时
  report.go         原始文本 + JSON + Markdown 报告与环境指纹（含沙箱后端）
  compare.go        与固定参考机 baseline 对比（只提示）
  bench_test.go     把 suite 扇出成 go test -bench 的子基准
  cmd/vbox-bench/   runner：调用 go test/测试二进制、跑全量或子集、写报告、compare 子命令
  baseline.<goos>-<goarch>.<profile>.json   固定参考机的版本基线
  reports/          本地产物（不入库）
```

`Case` 字段约定：

| 字段 | 含义 |
| --- | --- |
| `Group` | 能力维度（§4 的组名），报告按它分组 |
| `Name` | 用例名；runner 以 `Group/Name` 选择，原生 `go test -bench` 使用 `Vbox/Group/Name` |
| `Noise` | 按**具体用例**标记：`stable` 仅限纯 CPU；凡触达文件系统、ACL、进程、套接字或 DNS 均为 `noisy` |
| `Requires` | 前置能力（真实沙箱后端、POSIX shell、loopback 可用等），缺失即 skip 并写明原因 |
| `BenchTime` | 可选的 Go benchmark 时长或固定次数（如 `1s`、`20x`）；空值使用 runner 分组默认值 |
| `ColdProcess` | 每个样本由独立测试进程执行并固定 `1x`；用于不可通过公开 API 重置的后端 probe |
| `Fn` | `func(b *testing.B)`；完整正确性在计时前预检，循环内只保留轻量 guard |

## 4. 能力维度与用例

规模都是固定值（写在 `fixtures.go`），保证工作量一致。表规模统一取 10 / 100 / 1000 行；首轮实现不铺满所有组合，先落每组的代表性用例。

所有用例在有意义的场景统一记录 `ns/op`、`B/op`、`allocs/op`；吞吐用例用 `SetBytes` 记录每次操作字节数。`ns/行` 只作为整表操作的派生归一指标，不解释成单行匹配成本。

| 维度 | 用例 | 指标与分类 |
| --- | --- | --- |
| compile | `ParseFSRule` / `ValidateFSRules`；`ParseNetRule` / `ParseEntry` / `ParseRuleEntry` / `ValidateEntries` / `ValidateTargetRules`；行内含 level 前缀、段内 `*`、跨层 `**`、`?`、变量展开 | 纯解析为 `stable`；`CompileFSRules` / `NewFSRuleSet` 若做 canonical 归一并触达文件系统，单列 `noisy` 用例；ns/op、ns/行 |
| canonical | `Canonical` / `CanonicalNoFollow` / `CanonicalPattern` / `DualForms` / `DualList`；`ExpandVars` / `JoinPattern` / `DedupClean`；路径深度 1 / 8 / 32 | 后者中不触达宿主的纯字符串操作为 `stable`；`EvalSymlinks` 路径使用固定临时目录与符号链接夹具，标 `noisy`；ns/op |
| match-fs | `MatchPattern`（裸路径 / 段内 `*` / 跨层 `**` / `?`）；纯 `MatchPath`；`Match` / `MatchNoFollow` / `Resolve`；命中分布（首行 / 中位 / 末行 / 未命中兜底）× 表规模；动态 `Resolve` 行（`Handled` true / false）；`Err` 非 nil 的 fail-closed 路径 | `MatchPattern` 与预规范化路径上的 `MatchPath` 为 `stable`；会调用 `Canonical` 的入口单列 `noisy`，不与纯 matcher 混报；ns/op、ns/行 |
| match-net | `NetRuleSet.Resolve` / `Match`；`EntryMatch`（域名通配、端口 `*` 交集语义）；命中分布 × 表规模；非法目标 fail-closed | `stable`；ns/op、ns/行 |
| preflight | `CheckNetPolicy("darwin"\|"linux"\|"windows", …)` × 表规模（间接覆盖 `compileNetPlan` 与 `NetCaps` 投影）；`ValidateUpstreamProxy`；`CheckFSGrantTarget` | 前两者为 `stable`；Windows `CheckFSGrantTarget` 读取真实 ACL，单列真机 `noisy` 用例；ns/op |
| launch（真机） | trivial argv（POSIX `sh -c true` / Windows `cmd /c exit 0`，缺失即 skip）：原生 `exec.CommandContext` 基线 vs confined；表规模 10 vs 500 行；含 deny 行 vs 无 deny 行；同一 `Manager` 热缓存复用 vs 新 `Manager` 冷 deny cache；`SetStateDir` 指向独立临时目录 | `noisy`；ms/op，同时报告 confined − native 的绝对差值与相对开销；cold backend probe 单独采样 |
| egress（真机 darwin） | confined + `Net.Default = deny`：`launch + endpoint 建立`；每连接授权（DNS / IP 防护）；HTTP `CONNECT` / absolute-form / SOCKS5 `CONNECT` 隧道吞吐（loopback echo，固定 MiB）；显式 `UpstreamProxy`（loopback 假代理）；被拒目标必须失败 | `noisy`；ms/op、B/s。endpoint 建立不伪称纯内部耗时；IP 字面量与 DNS 路径分开，吞吐优先使用固定 IP |
| process | native / NoSandbox / confined 的 stdin → stdout 原始字节管道吞吐（固定 MiB）；native / confined 的 ctx 取消到进程退出延迟；`ScrubEnv` 开销 | `noisy`，纯 `ScrubEnv` 除外；B/s、ms/op。正常非零退出断言 `*exec.ExitError`；取消按原生结果接受 `*exec.ExitError` 或 `context.Canceled`，不在 vbox 内强制改写 |

### 4.1 冷、热状态口径

- **warm**：先执行预热样本并丢弃，再复用同一 `Manager`；后端 probe 与 deny cache 均已热。
- **cold deny cache**：每轮使用独立 `Manager` 并正确 `Close`，构造与清理排除在计时之外，不把首次校准后的热缓存误报成冷启动。
- **cold backend probe**：`selectBackend` 的探测结果在库进程生命周期内缓存，公开 API 不能重置；每个样本由独立测试进程执行，测试进程自身的启动不计入计时。
- 同一报告不得把 cold 与 warm 样本合并求中位数。

### 4.2 egress helper

公开 API 不向父进程暴露内部 endpoint 与 token。egress 用例通过 `Manager.CommandContext` 启动本包 helper 子进程，由 helper 显式使用注入的 HTTP/SOCKS 代理配置访问固定 echo / 假上游：

- helper 不读取宿主 ambient proxy 来选择上游，不记录代理 URL、token 或完整环境。
- 建立、连接、传输分别记录能由公开边界支持的指标；不能分离的阶段使用组合名称，不做内部归因。
- 吞吐主路径使用固定 IP；DNS 用例单列并标 `noisy`，避免把系统 resolver 与外部网络波动混入代理吞吐。
- 取消用例先等 helper 输出 readiness，再从取消时刻计到 `Cmd.Run` 返回，并断言进程树退出及原生取消错误；取消同时关闭父进程持有的 stdin，结束 os/exec 的输入复制 goroutine。

## 5. 真机矩阵与 skip 纪律

- launch / egress / process 三组需要真实主机：darwin（Seatbelt）、linux（`bwrap` + 可用 user namespace）、windows（真实 token 与对象句柄）。canonical 的宿主路径用例同样依赖真实文件系统。
- 能力缺失必须 skip 并写明原因（沿用根包 `testenv_test.go` 的口径），不得把环境差异报成用例失败；报告里列全跳过项与原因。
- 沙箱能力探测必须做功能性 probe，不能只用 `LookPath` 判断二进制存在。probe 发生在正式采样前，其结果同时用于后端指纹与 warm 预热。
- 报告环境指纹必须写清后端：`seatbelt` / `bwrap` / `windows-token` / `native-baseline` / `nosandbox-baseline`，以及是否 `Manager.SetNoSandbox`。
- native 与 `NoSandbox` 只作为**基线对照**出现，显式标注，不读全局配置、不代表默认姿态。
- 跨 `GOOS` 编译或 `go vet` 通过不算行为验证；只 build-verified 的平台在报告里写「not verified」。
- 所有真机用例串行执行。Windows 使用每次运行新建的临时目录与独立 state dir，不在仓库、用户目录或真实授权目录上制造 deny ACE；`SetStateDir` 是进程级全局状态，禁止并行设置。

## 6. 运行方式

```sh
cd bench
GOWORK=off go vet ./...
GOWORK=off go test -bench . -run '^$' -benchmem -count 5                    # 全量
GOWORK=off go test -bench 'Vbox/match-fs/' -run '^$' -benchmem              # 单组
GOWORK=off go test -bench 'Vbox/launch/' -run '^$' -benchtime=20x -count 3  # 进程类烟测
GOWORK=off go run ./cmd/vbox-bench -count 5 -out reports                    # 写原始文本 + JSON + Markdown
GOWORK=off go run ./cmd/vbox-bench -bench 'launch/' -benchtime=20x -count 5 -out reports
GOWORK=off go run ./cmd/vbox-bench -testbin /path/to/bench.test -count 5 -out reports
GOWORK=off go run ./cmd/vbox-bench compare baseline.darwin-arm64.mbp.json reports/latest.json
```

- runner 调用 `go test` 或编译后的测试二进制执行同一份 `Case.Fn`，显式传递 `-bench`、`-benchtime`、`-count` 与 `-benchmem`（直接执行测试二进制时使用对应的 `-test.*` 参数）；**不另写一套 `testing.Benchmark` 计时循环**。这样原生保留失败详情、skip 原因和固定次数语义。
- runner 可以按用例分组串行调用，以应用不同 `BenchTime`；进程 / 代理 / ACL 用例不与自身或其他真机用例并发。
- `20x -count 3` 只用于烟测。正式基线至少保留 5 个有效样本，具体固定次数根据 pilot 的方差与耗时决定。
- warm 用例的预热样本不计入统计；cold backend probe 每样本使用独立进程。每次调用的原始输出均保留，不能只留一个汇总值。
- 根目录的白盒微基准单独跑：`go test -bench . -run '^$' -benchmem`（不进报告）。

## 7. 正确性护栏

- 判定类在计时前完整断言 `Decision`（`Allow` / `Matched` / `Effect` / `Level`）与 `Resolve` 的 `(allow, matched)`。
- 编译类在计时前断言行数、level、效果与错误类型：语法错误与 `UnsupportedError` 必须保持不同类型。
- 计时循环内只做必要的错误分支、退出码或字节数检查；纯函数用结果 sink 防止调用被优化掉。不得在每次快速判定中重复执行完整结果比较而淹没被测开销。
- launch 类断言退出码与 stdout；egress 类断言隧道字节数，且**被拒目标必须失败**（不得退化成直连）。
- bench 不得引入任何「为了跑通而放宽」的路径：遇到 fail-closed 拒绝是预期结果，用例把它断言成拒绝。

## 8. 报告与基线

- `bench/reports/<UTC 时间>-<goos>-<goarch>.txt|json|md` 是本地产物，不入库。文本保存 Go 原生输出，JSON 保存每次样本的 `N`、总耗时、`ns/op`、`B/op`、`allocs/op`、吞吐与自定义指标，Markdown 只负责展示。
- 环境指纹至少包含：逻辑参考机 profile、CPU、OS/kernel 或 Windows build、Go 版本、vbox revision 与 dirty 状态、沙箱后端及可得版本、fixture/schema 版本。
- 基线按固定参考机分文件 `bench/baseline.<goos>-<goarch>.<profile>.json`，**每个版本一次**：发版时由维护者在对应真机重跑并替换；日常改动不动基线、不 bump 版本号。
- `compare` 输出每个用例的 Δ%（中位数 + MAD 离散度）。`stable` 至少需要 5 个有效样本；默认 `|Δ中位数| > 20%`，且新旧样本各至少 5 个、`MAD / |中位数| ≤ 10%` 时才标红，`noisy` 组只列数字。**只提示，不阻断。**
- 指纹不一致（参考机、后端、CPU、Go 版本、fixture/schema 不同）时必须显式警告，只并排展示，不标红、不称为性能回归。
- 原始文本可直接交给固定版本的外部 benchstat；自定义 compare 与 benchstat 的结论不得混写成同一统计口径。

## 9. 与 vsh / aic 的关系

- vbox + vsh 的**联合基准**（vsh 调度 + vbox 沙箱子进程的端到端开销）放在 aic 仓，不进 vbox / vsh。
- 本仓 bench 只测 vbox 自身能力；文档与用例都不写产品侧命令体系、配置域或集成方式。

## 10. 实施步骤

P0（已完成纵向切片并补齐代表性用例）：

1. 建 `bench/` module、`suite.go` 注册表、`fixtures.go`、`guards.go`、`bench_test.go`。
2. 首部落 `CompileFSRules`、纯 `MatchPath`、`NetRuleSet.Resolve`：10 / 100 / 1000 行与代表性命中分布，不一次铺满全部 API 组合。
3. 落 runner、原始文本 + JSON + Markdown 报告与环境指纹；在同一参考机连续跑两轮，确认样本能解释、离散度可接受。
4. 再补 canonical 的宿主路径用例、其余 compile / match-fs / match-net / preflight 用例，并逐案标 `Noise`。

P1（已完成三平台真机验证）：

5. launch 与 process 两组，明确 cold / warm 与原生 `exec.Cmd` 对照，三平台各真机跑一次；跳过项与后端写进报告。
6. Windows ACL 与取消语义只在真实 Windows 验收；文本转码性能不属于 vbox。

P2（egress/compare 已完成，版本基线待发版）：

7. egress 组（darwin 真机，helper 子进程 + loopback echo + 假上游）。
8. `compare.go` 已实现；各固定参考机 `baseline.*.json` 首次入库时机跟随发版，由维护者决定。

实机记录（2026-12-17）：旧 `RunProcess` API 已在 mbp darwin/arm64 Seatbelt、OrbStack linux/arm64 bwrap、DESKTOP-6QGJPLH windows/amd64 windows-token 完成 3 轮 launch/process；Windows RawOutput/文本对照与 ACL 前置检查真实执行，darwin 的 7 个 egress 用例完成 3 轮。新 `Cmd` 已于同日在 mbp 的**非沙箱外层环境**完成 launch/process 全组 20x 复验，native、NoSandbox、Seatbelt confined、cold backend、500 行规则及取消用例均真实执行通过。Linux 报告 CPU 为 unknown；Windows 源码包通过 runner `-revision` 显式补充 revision。

验收：`GOWORK=off go vet ./...` 干净、`GOOS=windows go vet ./...` 与 `GOOS=linux go vet ./...` 干净；全量跑通且每个用例都有预检断言与轻量 guard；跳过项都有原因；原始样本完整；cold / warm 不混报；指纹不一致不标回归；`stable` 组同一参考机两次跑离散度可接受。

## 11. 风险与已知边界

- 进程启动耗时的方差远大于纯判定：固定次数、串行执行、标 `noisy`，不与 `stable` 组混排比较；烟测样本不能直接形成正式基线。
- canonical 与 deny 实例化会受文件系统内容、OS 缓存和符号链接状态影响，必须使用隔离夹具并保留环境指纹。
- 缓存类数字（快照 / deny 覆盖缓存）只能通过 `Cmd.Run` 前后两次调用间接观察（首次未命中、后续命中）；白盒数字走根包微基准，不进报告。
- egress 组依赖 Seatbelt、helper 子进程与 loopback echo server，非 darwin 一律 skip；DNS 路径不能与固定 IP 吞吐混报。
- Windows ACL / Job Object 相关用例只在真实 Windows 上有意义；CI 构建不等于跑过，基准产生的 ACL 状态必须限制在独立临时目录内。
