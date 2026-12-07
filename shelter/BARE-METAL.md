# 在 TDX 裸金属上启动 Trustee TDVM

Shelter 在物理宿主上用 QEMU/KVM 启动 Trustee TDVM。TDVM 内运行 KBS、AS、RVPS、Gateway 和管理前端。后端服务通过来宾回环地址通信，宿主通过 `127.0.0.1:8082` 访问 HTTPS。Shelter 单独分配一个宿主回环端口，用于获取来宾 `8006` 上的启动证明证据。

## 准备

- 安装支持 V2 本地 TDX 目标和 `artifact.image.rootfs` 的 Shelter。示例基于 Shelter `0.4.0` 源码 `dce5f6b8`。宿主需要启用 TDX Module 和 KVM TDX，提供兼容的 QEMU、TDVF/OVMF 及 QGS。在 Shelter 的 operator config 中设置 `tools.qemu.tdx`、`run.cc-mode = "tdx"`、`run.firmware`、`run.tdx.quote-generation-endpoint` 和 `tools.attestation-challenge-client`。动态链接的 verifier 还需要在 `attestation-verifier.runtime` 中固定 DCAP 库和 QCNL 配置。配置完成后运行 `shelter doctor --mode tdx`。[Intel TDX 宿主配置](https://cc-enabling.trustedservices.intel.com/intel-tdx-enabling-guide/05/host_os_setup/)
- 按[部署指南](README.md#1-准备部署机)中的 RPM 下载命令准备锁定的 `trustee` 和 `trustee-frontend`，并准备一个 Ed25519 管理公钥。设置 `RPM_DIR`、`ADMIN_PUB`、`PCCS_URL`、`NTP_SERVER`。NTP 和 HTTPS PCCS 应从 TDVM 可达。AS 通过 PCCS 获取 TDX 验证材料，宿主 QGS 负责生成 Quote。
- 设置 `ATTESTATION_CHALLENGE_CLIENT_WORK_DIR`，在其 `token/ear/policies/opa/default.tdx-appraisal.json` 中配置运营方审核过的完整启动度量（`launch_measurements`）和允许的 TCB 状态（`accepted_tcb_statuses`）。完整度量绑定 TDX 平台、固件和本次来宾启动。云平台参考值需按本地宿主和镜像重新审核。

如果旧版 QEMU 报 `Property 'host-x86_64-cpu.shstk' not found`，在 operator config 中显式选择该版本支持的 CPU 选项。已在 Intel QEMU 8.2.2 上验证以下配置，固件使用与该 QEMU 和宿主匹配的 Shelter TDVF。

```toml
[run.cpu]
model = "host,pmu=off,-kvm-steal-time,tsc-freq=1000000000"
```

## 构建并启动

```bash
ctx="$HOME/trustee-bare-metal-build"
bash shelter/prepare.sh "$ctx" "$ADMIN_PUB" --target bare-metal \
  --rpm-dir "$RPM_DIR" --pccs-url "$PCCS_URL" --ntp-server "$NTP_SERVER"
shelter config validate -c "$ctx/shelter.yml"
shelter build -t trustee-tdx-local "$ctx"
shelter run --plan --target bare-metal trustee-tdx-local
shelter run -d --target bare-metal --name trustee-local \
  --report trustee-launch-report.json trustee-tdx-local
shelter inspect trustee-local
jq -e '.attestation.status == "passed"' trustee-launch-report.json
```

该目标显式选择 `mode: tdx`、`trust: confidential` 并要求启动证明。缺少批准的 appraisal 或证明失败时，Shelter 拒绝完成启动。

可在 ALinux 3/4 构建机上完成镜像构建，通过 `shelter image pack` 与 `shelter image unpack` 将产物交付到已配置 Shelter 和 TDX 工具的宿主，再执行启动步骤。
如果宿主系统盘空间有限，在导入、启动和后续管理命令中统一使用 `shelter --work-dir /path/to/data/shelter ...`，将镜像和来宾数据放到数据盘。

## 管理与验收

从受信宿主控制台读取启动串口上的实例公有 CA，并在可信管理通道核对其指纹。启动 Quote 验证与 CA 信任建立是两个步骤。

```bash
set -o pipefail
shelter logs trustee-local | python3 shelter/fetch-ca.py --serial-log > trustee-ca.pem
python3 shelter/tests/bare-metal.py --from-host --ca-file trustee-ca.pem
```

在宿主浏览器中将 `trustee.internal` 解析到回环地址，导入实例公有 CA，再访问 `https://trustee.internal:8082` 并使用对应管理私钥登录。先检查服务健康，再按[验收指南](tests/README.md)验证管理操作和独立 TDX 客户端取密。

本地目标保留普通可写系统盘，便于重启后继续使用 CA、策略和资源。部署方需要信任镜像来源和持久存储。TDX 启动证明覆盖经审核的度量，磁盘上的数据保护由部署方单独配置。

用 `shelter stop trustee-local` 停机保留状态，随后可用 `shelter start trustee-local` 恢复。确认状态已备份并且无需保留后，用 `shelter rm trustee-local` 清理本地实例。
