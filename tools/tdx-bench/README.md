# 在两台主机上复测 Trustee TDX 服务端性能

[性能快照](../../docs/performance_zh.md)使用一台普通验证机和一台真实 Intel TDX 负载机。验证机不需要 TDX。两端使用同步的系统时钟，独占测试资源，所有场景串行运行。

## 运行前

| 位置 | 依赖 |
| --- | --- |
| 两台主机 | Linux x86-64、Bash、Python 3.9+（汇总与绘图），负载机可使用 Python 3.6、时间同步、隔离私网 |
| 构建机 | Trustee 构建依赖、Rust 1.88.0、protoc、OpenSSL 开发包、Intel DCAP 开发库、Go 1.25+ |
| 验证机 | OpenSSL 1.1.1 或更新版本、sysstat、Intel DCAP 运行库、可访问的 HTTPS PCCS SGX v4 入口 |
| 负载机 | 可读写 `/dev/tdx_guest`，内核支持 GET_REPORT0、GET_QUOTE，可读 `/sys/firmware/acpi/tables/data/CCEL` |

仅在隔离的测试环境运行。测试配置使用私网 HTTP、临时签名证书、空 RVPS 和固定的 32 B 测试资源。策略仅核对资源路径、TDX 类型和硬件评估。验证机的私网端口只允许负载机访问。不要接入生产数据或将测试策略带到生产环境。

## 构建

在仓库根目录运行。复核现有快照时，`SRC` 指向[清单](../../docs/performance/build.json)中 `trustee` 提交的独立源码目录，压测工具取自包含本页的工作树。以下命令在同一目标目录复用依赖，每次编译完立即保存相应二进制。

```bash
set -euo pipefail
tool="$PWD/tools/tdx-bench"
rev=$(python3 -c 'import json; print(json.load(open("docs/performance/build.json"))["trustee"])')
SRC=$(mktemp -d)/source
git worktree add --detach "$SRC" "$rev"
for backend in ffi rust; do
    cargo +1.88.0 build --manifest-path "$SRC/Cargo.toml" --release --locked \
      -p kbs -p attestation-service --bin kbs --bin grpc-as --bin restful-as \
      --no-default-features \
      --features "kbs/coco-as-builtin-no-verifier,kbs/coco-as-grpc,attestation-service/tdx-dcap-$backend,attestation-service/restful-bin,attestation-service/grpc-bin,attestation-service/rvps-grpc" \
      --target-dir "$SRC/target"
    mkdir -p "$tool/bin/$backend"
    cp "$SRC"/target/release/{restful-as,kbs,grpc-as} "$tool/bin/$backend/"
done
strip --strip-debug "$tool"/bin/ffi/*
strip --strip-all "$tool"/bin/rust/*
cd "$tool"
go test ./...
CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags='-s -w' -o trustee-tdx-perf .
sha256sum bin/*/* trustee-tdx-perf
```

用 `readelf -d` 核对三份 FFI 产物均依赖 `libsgx_dcap_quoteverify.so.1`，三份 Rust 产物均无此依赖。构建路径、工具链或系统库变化可能改变摘要值。实测使用 systemd 为各进程分别设置缓存目录和 CPU 0–7 亲和性。下面的前台脚本提供同配置的复测入口，继承主机可用 CPU 集合。

## 启动验证机

将本目录和 `bin/` 复制至专用验证机的新目录。下文所有命令都在各自主机的工具目录执行。设置 `SERVER_IP` 为验证机私网 IPv4，`PCCS_URL` 为以 `/sgx/certification/v4/` 结尾的 HTTPS URL。

```bash
bash server.sh "$SERVER_IP" "$PCCS_URL"
```

| 部署 | Intel DCAP FFI | 纯 Rust |
| --- | --- | --- |
| REST AS | 8082 | 8083 |
| KBS 内置 AS | 8080 | 8180 |
| KBS 调用同机 gRPC AS | 8081 | 8181 |
| 独立 AS，仅本机回环 | 50004 | 51004 |

在另一终端启用采样。`sample.py` 每 100 ms 读取各进程的累计 CPU 时间和 RSS，要求 `getconf CLK_TCK` 为 100。`sar` 每秒采集整机 CPU。

```bash
d=diagnostics/verifier-system
mkdir -p "$d"
LC_ALL=C sar -o "$d/sar.bin" 1 >/dev/null & sar_pid=$!
mapfile -t pids < fixture/pids
python3 sample.py "${pids[@]}" & sample_pid=$!
```

## 在 TDX 负载机运行

负载机需 `trustee-tdx-perf`、`run-matrix.sh` 和 `sustain.sh`。使用可读写 TDX 设备、可读取 CCEL 的账号（实测均需 root），在空的输出目录开始。先做 12 组冒烟检查，再连续执行正式测试。每个套件创建独立目录，已有同名目录时退出。

```bash
set -euo pipefail
for suite in smoke signed raw attest get split cookie bearer; do
    bash run-matrix.sh "$SERVER_IP" "$suite"
done
SERVER_IP="$SERVER_IP" bash sustain.sh
```

| 套件 | 实测操作 | 每轮样本 | 并发 |
| --- | --- | --- | --- |
| signed | 一次性挑战的 AS 验证 | 预制批次 | 1、8、16、32、64、128 |
| raw | AS 验证，轮转 32 份证据 | 预热 2 秒、计时 6 秒 | 同上 |
| attest / get | 内置 AS 验证 / 验证后取钥 | 预制批次 | 同上 |
| split | 同机 gRPC AS 验证及验证后取钥 | 预制批次 | 8、32、64 |
| cookie / bearer | 仅取钥，复用会话或令牌 | 预热 2 秒、计时 6 秒 | 1、8、32、64 |
| sustain.sh（单列） | AS 轮转 32 份证据，各后端一轮 | 预热 3 秒、计时 60 秒 | 8 |

- 主矩阵每个测试点三轮，第二轮对调后端顺序。进程和缓存贯穿测试。脚本使用 `GODEBUG=asyncpreemptoff=1`，请求超时 10 秒。
- 固定批次使用 12 个预制协程。C1 共 256 项，其他档各 1,024 项，均分给工作协程。挑战申请、临时密钥和真实 Quote 在计时前准备，逐项检查绑定和批次内唯一性。没有单独的批次内预热。最后几个工作协程收尾时实际并发会降低。
- 取钥使用 `ECDH-ES+A256KW` 和 `A256GCM`。收到完整响应后停止计时，随后逐项认证、解密并核对明文。验证成功仅要求 HTTP 200 和令牌结构符合预期。结果不代表生产信任策略通过率。
- 每个窗口保留 JSON 摘要和压缩 CSV。若预制失败、响应错误或校验失败，脚本会停止。保留失败现场并记录原因，避免只选择最快的轮次。

## 校验与更新

负载完成后，在验证机的采样终端停止采集。在运行 `server.sh` 的终端按 Ctrl+C 停止服务。

```bash
kill -TERM "$sample_pid" "$sar_pid"
wait "$sample_pid"
wait "$sar_pid" || true
LC_ALL=C sadf -d "$d/sar.bin" -- -u > "$d/cpu.csv"
```

将负载机的 `results/`、`sustained/` 和验证机的 `diagnostics/` 放在同一个本地目录 `RUN` 下。不要复制 `fixture/`，其中包含临时私钥。

```bash
python3 summarize.py --root "$RUN"
python3 summarize.py --root "$RUN" --sustained
```

脚本校验窗口完整性、场景参数、原始样本与摘要一致性，并将逐轮指标写入 `$RUN/runs.csv`。`--partial` 可检查部分场景。进程 CPU 用窗口内首末采样的累计时间差除以采样跨度。整机 CPU 取完全落在窗口内的 1 秒区间的 user、nice 和 system 占比之和的中位数。缺少完整秒时整机数据留空。gRPC 的两个进程先同刻相加，再取 RSS 最大值。

`--sustained` 单独复核 60 秒窗口并写入 `sustained.csv`，按完成时间分秒，`all` 行的 P95 用整轮样本计算。

在仓库根目录执行 `python3 tools/tdx-bench/snapshot.py --check` 可离线验证已提交快照，无需 TDX。更新时用完整复测数据替换 `docs/performance/` 下的 `runs.csv` 与 `sustained.csv`，同步维护 `build.json`、环境描述和方法变更，运行 `python3 tools/tdx-bench/snapshot.py` 后检查差异。仓库只保留脱敏的逐轮结果和二进制摘要。
