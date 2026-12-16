# vbox bench

独立、非发布的公开 API 性能基准模块。已覆盖 FS/Net 解析编译、canonical、纯与宿主相关判定、preflight、三平台 launch/process、darwin egress 与同环境 compare，不修改根模块依赖或沙箱语义。

## 运行

```sh
cd bench
GOWORK=off go test ./...
GOWORK=off go test -bench 'Vbox/match-net/' -run '^$' -benchmem -count 5
GOWORK=off go run ./cmd/vbox-bench -count 5 -profile local -out reports
```

快速烟测可缩短采样：

```sh
GOWORK=off go run ./cmd/vbox-bench -bench 'match-net/' -benchtime=100ms -count 3 -out reports
```

runner 对每个 case 调用原生 `go test`，默认每样本计时 100ms（可用 `-benchtime` 覆盖），保留每次样本，写出带时间戳的 `.txt`、`.json`、`.md`，并刷新 `latest.*`。无 Go 工具链的目标机可先用 `go test -c` 构建测试二进制，再通过 `-testbin /path/to/bench.test` 执行。`-profile` 是固定参考机的逻辑名称；源码包不含 `.git` 时用 `-revision <hash>` 补齐指纹。不同机器或环境的绝对数字不可直接比较。

```sh
GOWORK=off go run ./cmd/vbox-bench compare old.json reports/latest.json
```

`compare` 对 stable 用例检查样本数、MAD 与环境指纹，只提示、不阻断；noisy 用例只列数字。固定参考机版本基线尚未入库，入库时机跟随发版。完整实施与实机记录见 `../docs/development/benchmarks.md`。
