#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate the TDX performance page and its SVG charts from the same windows."""
import argparse
import csv
import json
from math import isclose, isfinite
from pathlib import Path
from statistics import median, pstdev

from charts import chart, deployment, overview, stability
from summarize import CASES, FIELDS, check

DOCS = Path(__file__).resolve().parents[2] / 'docs'
RPS = 'throughput_ops_s'
P95 = 'p95_ms'
BACKENDS = {'rust': 'Rust', 'ffi': 'FFI'}
# Ordered by reader question, not by the execution order.
SCENES = [
    ('signed', 'as-verify-challenge', 'rest', 'AS 独立签名挑战', 'REST AS  /  Signed challenge',
     '每个请求都有独立的签名挑战和绑定该挑战的 TDX Quote。只计一次 `POST /attestation`，包含挑战校验、证据验证、策略评估和签发 EAR。'),
    ('raw', 'as-verify', 'rest', 'AS 轮转 32 份证据', 'REST AS  /  Rotating 32 quotes',
     '每轮预采 32 份带随机绑定数据的真实 Quote，轮转提交，无签名挑战。每次仍执行验证和签发。两种负载的证据复用方式和批次边界不同，耗时之差无法单独归因于挑战校验。'),
    ('attest', 'kbs-verify', 'builtin', '内置 AS 验证', 'KBS  /  Built-in AS  /  Attest',
     '计时前为每项准备独立的会话、nonce、临时密钥和 Quote。计时从提交 `POST /kbs/v0/attest` 到收到证明令牌，每个会话只提交一次。'),
    ('get', 'kbs-verify-get', 'builtin', '内置 AS 验证后取钥', 'KBS  /  Built-in AS  /  Attest + GET',
     '同一操作先提交 `/attest`，再用新会话 GET 一份 32 B 资源。两个请求串行完成，合计一笔成功操作。'),
    ('grpc-attest', 'kbs-verify', 'grpc', '同机 gRPC AS 验证', 'KBS  /  Local gRPC AS  /  Attest',
     'KBS 通过本机回环调用独立 AS。仅比较与内置 AS 共同测过的并发档。进程 CPU 和 RSS 包含两个进程。'),
    ('grpc-get', 'kbs-verify-get', 'grpc', '同机 gRPC AS 验证后取钥', 'KBS  /  Local gRPC AS  /  Attest + GET',
     '与内置 AS 使用同一资源策略、加密算法和计时边界。部署方式同时改变进程、调度和通信路径。'),
    ('cookie', 'kbs-session', 'builtin', '复用 Cookie 取钥', 'KBS  /  GET with session cookie',
     '每个工作协程在计时前完成一次证明，随后复用会话 Cookie。计时内只调用资源 GET。'),
    ('bearer', 'kbs-bearer', 'builtin', '复用 Bearer 取钥', 'KBS  /  GET with bearer token',
     '每个工作协程在计时前取得证明令牌，随后通过 Authorization 头提交。两组 GET 的图例标识部署构建，窗口内均不再验证 Quote。'),
]


def read_runs(path):
    runs = {}
    with path.open(encoding='utf-8', newline='') as stream:
        reader = csv.DictReader(stream)
        check(reader.fieldnames == FIELDS, 'Unexpected CSV schema')
        for row in reader:
            case = row['scenario'], row['deployment']
            c, repeat, backend = int(row['concurrency']), int(row['repeat']), row['backend']
            check(c in CASES[case] and backend in BACKENDS and repeat in (1, 2, 3), 'Unexpected run')
            key = (*case, c, backend, repeat)
            check(key not in runs, 'Duplicate run')
            r = {k: float(row[k]) for k in FIELDS[5:] if row[k]}
            check(all(isfinite(v) and v >= 0 for v in r.values()), 'Invalid measurement')
            check(r['process_samples'] and r['rss_max_mib'] and r['ok'], 'Incomplete measurement')
            check(isclose(r['ok'] / r['elapsed_s'], r[RPS]), 'Rate mismatch')
            check(0 < r['p50_ms'] <= r['p90_ms'] <= r[P95] <= r['p99_ms'] <= r['max_ms'],
                  'Inconsistent percentiles')
            if case[0] in ('as-verify', 'kbs-session', 'kbs-bearer'):
                check(r['elapsed_s'] == 6, 'Unexpected duration')
            else:
                check(r['ok'] + r['failed'] == (256 if c == 1 else 1024), 'Unexpected batch size')
            runs[key] = r
    check(len(runs) == 6 * sum(map(len, CASES.values())), 'Incomplete matrix')
    return runs


def group(runs, scenario, deployment):
    result = {}
    for backend in BACKENDS:
        for c in CASES[scenario, deployment]:
            rows = [runs[scenario, deployment, c, backend, i] for i in (1, 2, 3)]
            pt = {}
            for metric in set.intersection(*(set(r) for r in rows)):
                values = [r[metric] for r in rows]
                pt[metric] = min(values), median(values), max(values)
            pt['success'] = sum(r['ok'] for r in rows)
            pt['errors'] = sum(r['failed'] for r in rows)
            result[c, backend] = pt
    return result


def table(head, rows):
    def line(row):
        return '| ' + ' | '.join(map(str, row)) + ' |'
    return '\n'.join([line(head.split()), line(['---'] * len(head.split())), *map(line, rows)])


def detail(points, levels):
    for c in levels:
        for b, label in BACKENDS.items():
            p = points[c, b]
            rate = p[RPS][1]
            yield (c, label, f'{rate:,.2f}', *[f'{p[m][1]:.2f}' for m in
                   ('mean_ms', 'p50_ms', 'p90_ms', P95, 'p99_ms')],
                   f"{p['process_cpu_pct'][1]:.1f}", f"{p['rss_max_mib'][1]:.1f}",
                   f"{p['success']:,.0f}/{p['errors']:.0f}")


def best(points, backend, limit=None):
    valid = [(c, p) for (c, b), p in points.items()
             if b == backend and not p['errors'] and (limit is None or p[P95][2] <= limit)]
    if not valid:
        return '—'
    c, p = max(valid, key=lambda row: row[1][RPS][1])
    return f'{p[RPS][1]:,.2f} · C{c}'


def highlights(data):
    rows = []
    for key, _, _, name, *_ in SCENES:
        p = data[key]
        a, b = p[8, 'rust'], p[8, 'ffi']
        rows.append((name, f'{a[RPS][1]:,.2f}', f'{b[RPS][1]:,.2f}', f'{a[RPS][1]/b[RPS][1]:.2f}×',
                     f'{a[P95][1]:.2f}', f'{b[P95][1]:.2f}'))
    return table('场景 Rust次/s FFI次/s Rust/FFI Rust·P95 FFI·P95', rows)


def capacity(data):
    rows = []
    for key, _, _, name, *_ in SCENES[:6]:
        for b, label in BACKENDS.items():
            rows.append((name, label, *[best(data[key], b, cap) for cap in (50, 100, None)]))
    return table('场景 后端 P95≤50ms P95≤100ms 不限P95', rows)


def split(data):
    rows = []
    for c in (8, 32, 64):
        for b, label in BACKENDS.items():
            for key, name in (('get', '内置'), ('grpc-get', 'gRPC')):
                p = data[key][c, b]
                rows.append((c, label, name, *[f'{p[m][1]:.2f}' for m in
                             ('verify_mean_ms', 'resource_mean_ms', 'mean_ms', P95)]))
    return table('C 后端 AS 验证均值 GET均值 总均值 总P95', rows)


def comparisons(data):
    rows = []
    for c in (8, 32, 64):
        for b, label in BACKENDS.items():
            pair = [data[key][c, b] for key in ('attest', 'grpc-attest', 'get', 'grpc-get')]
            q = [r[RPS][1] for r in pair]
            rows.append((c, label, f'{q[0]:.2f}', f'{q[1]:.2f}', f'{q[1]/q[0]-1:+.1%}',
                         f'{q[2]:.2f}', f'{q[3]:.2f}', f'{q[3]/q[2]-1:+.1%}'))
    return table('C 后端 内置验证 gRPC验证 变化 内置验证取钥 gRPC验证取钥 变化', rows)


def describe(points):
    rows = []
    for b, name in BACKENDS.items():
        c, p = max(((c, p) for (c, backend), p in points.items() if backend == b),
                   key=lambda item: item[1][RPS][1])
        lo, v, hi = p[RPS]
        rows.append(f'{name} 的最高中位数在 C{c}，为 {v:,.2f} 次/秒（三轮 {lo:,.2f}–{hi:,.2f}），P95 {p[P95][1]:.2f} ms')
    return '。'.join(rows) + '。'


def long_run(path):
    with path.open() as f:
        records = list(csv.DictReader(f))
    check(len(records) == 122, 'Expected 60 seconds plus a pooled result per backend')
    rows, series = [], []
    for b, name in BACKENDS.items():
        data = [r for r in records if r['backend'] == b]
        check([r['second'] for r in data] == [str(t) for t in range(1, 61)] + ['all'],
              'Missing or out-of-order one-second sample')
        values = [int(r['ok']) for r in data[:-1]]
        total = int(data[-1]['ok'])
        check(min(values) >= 0 and sum(values) == total and total > 0, 'Wrong completion count')
        series.append(values)
        rows.append((name, f'{total:,}', f'{total/60:,.2f}', f'{min(values):,}–{max(values):,}',
                     f'{pstdev(values)/(total/60):.2%}', f"{float(data[-1][P95]):.2f}"))
    return table('构建 成功数 次/s 每秒范围 变异系数 P95(ms)', rows), stability(series, 60)


def observations(data):
    """Report changes at fixed loads without assigning a bottleneck."""
    signed, raw, builtin = (data[k] for k in ('signed', 'raw', 'attest'))
    a, b = signed[16, 'rust'], signed[32, 'rust']
    low, high = signed[16, 'ffi'], signed[64, 'ffi']
    left, right = raw[8, 'rust'], raw[32, 'rust']
    inline, split = builtin[32, 'ffi'], data['grpc-attest'][32, 'ffi']
    return (
        f"- **并发与吞吐**　独立签名挑战从 C16 增至 C32，Rust 吞吐变化 {b[RPS][1]/a[RPS][1]-1:+.1%}，"
        f"进程 CPU 从 {a['process_cpu_pct'][1]:.0f}% 变为 {b['process_cpu_pct'][1]:.0f}%。"
        f"轮转证据时，Rust 从 C8 到 C32 的吞吐变化为 {right[RPS][1]/left[RPS][1]-1:+.1%}。\n"
        f"- **吞吐与尾延迟**　独立签名挑战从 C16 增至 C64，FFI 吞吐变化 "
        f"{high[RPS][1]/low[RPS][1]-1:+.1%}，P95 从 {low[P95][1]:.2f} ms 变为 {high[P95][1]:.2f} ms。\n"
        f"- **部署影响**　C32 下，FFI 构建的 KBS 单独验证在内置 AS 和同机 gRPC AS 下分别为 "
        f"{inline[RPS][1]:,.2f} 和 {split[RPS][1]:,.2f} 次/秒。"
        f"同档 Rust 分别为 {data['attest'][32, 'rust'][RPS][1]:,.2f} 和 {data['grpc-attest'][32, 'rust'][RPS][1]:,.2f} 次/秒。进程级采样无法区分调度、队列和锁等待。"
    )


def generate(runs, meta, sustained):
    data = {key: group(runs, case, mode) for key, case, mode, *_ in SCENES}
    total = sum(int(r['ok']) for r in runs.values())
    failed = sum(int(r['failed']) for r in runs.values())
    outside = sum(int(r['finished_after_window']) for r in runs.values())
    reused = sum(int(r['ok']) for k, r in runs.items() if k[0] in ('kbs-session', 'kbs-bearer'))
    released = reused + sum(int(r['ok']) for k, r in runs.items() if k[0] == 'kbs-verify-get')
    sha = meta['trustee']
    ref = f'https://github.com/openanolis/trustee/tree/{sha}'
    low, avg, high = meta['private_rtt_ms']
    md = [f"""# Trustee TDX 服务端性能快照

## 部署测试环境

| 项目 | 实测配置 |
| --- | --- |
| 被测代码 | [openanolis/trustee `{sha[:12]}`]({ref})，Rust {meta['rust']}，Cargo release，锁定依赖。[二进制 SHA-256](performance/build.json) |
| 验证端 | 1 台普通 ECS，Intel Xeon Platinum 8575C，8 vCPU、32 GiB。服务进程均可用 0–7 号逻辑核 |
| 负载端 | 1 台 Intel TDX ECS，8 vCPU、32 GiB，Go {meta['go']}，通过 `/dev/tdx_guest` 生成真实 Quote，携带 CCEL |
| 系统与网络 | 同一可用区、同一私网子网，两端均为 `ecs.g8i.2xlarge`，Alibaba Cloud Linux 3，内核 `5.10.134-20.2.al8`，glibc 2.32。16 次 ICMP RTT 均值 {avg:.3f} ms，范围 {low:.3f}–{high:.3f} ms |
| 请求路径 | HTTP/1.1 长连接，直连 REST AS 或 KBS。KBS 使用内置 AS，或经回环调用同机 gRPC AS（连接池 100）。不经过 Gateway、TLS 终止或外部 KMS |
| 纯 Rust | `tdx-dcap-rust`，dcap-qvl {meta['dcap_qvl']}（`{meta['qvl_commit'][:8]}`）与 ring，进程内验证 |
| Intel DCAP FFI | `tdx-dcap-ffi`，动态链接 `libsgx_dcap_quoteverify`，libtdx-verify {meta['dcap_ffi']}。两种后端使用同一地域私网 PCCS |
| 策略与资源 | 默认 EAR 策略，空 LocalFs RVPS，KBS 内存会话。专用[测试策略](../tools/tdx-bench/resource-policy.rego)仅按 TDX 硬件评估与路径放行 32 B 测试资源。未配置镜像参考值 |

## 8 并发时，每秒能完成多少次证明或取钥

每轮用成功操作数除以实测秒数。下表取三轮中位数，P95 单位为 ms。C8 表示 8 个闭环工作协程。一次验证后取钥包含两次 HTTP 请求。最后两行复用已有授权，不产生新的 Quote 验证。

![八并发下的接口成功吞吐率](performance/overview.svg)

{highlights(data)}

共计 {len(runs)} 个窗口，{total:,} 次成功、{failed:,} 次失败。其中 {total-reused:,} 次包含 Quote 验证，{reused:,} 次只取钥。含取钥的 {released:,} 份成功响应均在计时后完成 JWE 认证解密和逐字节比对。

### 增加并发或切换部署后，吞吐与延迟怎样变化

{observations(data)}

## 如何读图

- **计时边界**　客户端从发起请求计到收完响应并完成必要的协议解析，包含私网往返。挑战申请、生成密钥与 Quote、客户端解密均在窗口外。证明成功要求 HTTP 200 和令牌格式正确，客户端未独立验签 EAR。
- **负载**　C 表示闭环工作协程总数。一次性证明批次在 C1 为 256 项，其余档为 1,024 项，计到最后一项完成。证据轮转和复用取钥每轮预热 2 秒、计时 6 秒，另有 {outside:,} 项在窗口结束后完成，已剔除。
- **统计**　横轴按实测档位等距排列，点为各指标三轮中位数，阴影覆盖最小至最大值。每轮按成功样本最近秩计算分位数。表中延迟均为 ms，成功/失败列为三轮合计。
- **资源**　每 100 ms 采集进程 CPU 时间和 RSS。100% CPU 表示一个逻辑核。RSS 为各轮窗内采样最大值的中位数（MiB），同机 gRPC 先按同一时刻求和。冒烟检查后复用服务进程，RSS 包括此前留下的会话和缓存。

## 延迟预算下的实测吞吐

下表按每秒成功操作数选择已测档位，写作「次/秒 · 并发」。50 ms 与 100 ms 为示例预算，要求三轮 P95 均达标且无失败。横线表示没有满足条件的实测档。短批次结果不能替代持续负载的容量验证。

{capacity(data)}

## 各场景实测"""]
    labels = ('AS · Signed challenge', 'AS · Rotating quotes',
              'Built-in · Attest', 'Built-in · Attest + GET',
              'gRPC · Attest', 'gRPC · Attest + GET',
              'GET only · Cookie', 'GET only · Bearer')
    rows = [(label, [data[key][8, b][RPS][1] for b in BACKENDS])
            for label, (key, *_) in zip(labels, SCENES)]
    files = {'performance/overview.svg': overview(rows)}
    for letter, (slug, case, mode, name, title, method) in zip('ABCDEFGH', SCENES):
        points = data[slug]
        levels = CASES[case, mode]
        series = [[points[c, b] for c in levels] for b in BACKENDS]
        files[f'performance/{slug}.svg'] = chart(f'{letter}   /   {title}', series, levels)
        summary = table('C 构建 次/s 均值 P50 P90 P95 P99 CPU% RSS 成功/失败', detail(points, levels))
        md.append(f"""### {letter}　{name}

{method}

![{name}的吞吐率、P95 延迟、进程 CPU 和 RSS](performance/{slug}.svg)

{describe(points)}

{summary}""")
    changes = [[100 * (data['grpc-'+k][c, b][RPS][1] / data[k][c, b][RPS][1] - 1)
                for k in ('attest', 'get')] for c in (8, 32, 64) for b in BACKENDS]
    files['performance/deployment.svg'] = deployment(changes)
    steady, files['performance/stability.svg'] = long_run(sustained)
    md.append(f"""## 相同并发下切换 KBS 部署方式

吞吐单位为次/秒。变化以同一后端、同一并发的内置 AS 为基准。

![相同并发与后端下，同机 gRPC 相对内置 AS 的吞吐变化](performance/deployment.svg)

{comparisons(data)}

### 验证与取钥各花多少时间

各阶段取自同一笔验证后取钥操作，单位为 ms。验证阶段计到收完 HTTP 响应，令牌解析和阶段切换计入总耗时，各列独立取三轮中位数。

{split(data)}

## 60 秒内的吞吐波动

主矩阵结束后，分别用 8 个协程轮转 32 份证据，预热 3 秒，各测一轮。下表单列统计。P95 从整轮请求计算，变异系数为每秒成功数的总体标准差除以均值。

{steady}

![每秒完成量相对各自均值的偏差](performance/stability.svg)

[逐秒记录](performance/sustained.csv)按完成时间分组，每个后端的 `all` 行汇总整轮样本。曲线仅反映这一分钟内的波动。

## 数据与复现

[全部 {len(runs)} 轮数据](performance/runs.csv)保留逐轮耗时、吞吐、阶段均值、P50 至 P99、最大值、CPU 与 RSS。[压测工具和运行步骤](../tools/tdx-bench/README.md)包括两种构建、环境准备、原始样本校验及出图命令。

更新快照时使用同一提交、同一部署和一整轮测试矩阵，核对环境信息，替换 `runs.csv`、`sustained.csv` 和 `build.json`，运行 `python3 tools/tdx-bench/snapshot.py`。表格和 SVG 同步生成，跨版本对比留在对应的测试报告中。""")
    files['performance_zh.md'] = '\n\n'.join(md) + '\n'
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='Fail if tracked output differs')
    args = parser.parse_args()
    runs = read_runs(DOCS / 'performance/runs.csv')
    meta = json.loads((DOCS / 'performance/build.json').read_text())
    for name, content in generate(runs, meta, DOCS / 'performance/sustained.csv').items():
        path = DOCS / name
        if args.check:
            check(path.read_bytes() == content.encode(), 'Stale ' + name)
        else:
            path.write_bytes(content.encode())


if __name__ == '__main__':
    main()
