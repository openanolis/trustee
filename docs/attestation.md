# 远程证明

## 使用方法

**步骤一**：在一个机密/可信实例（例如Intel TDX VM，Hygon CSV3 VM等）中，安装`attestation-agent`：

```shell
yum install attestation-agent
```

**步骤二**：修改attestation-agent配置文件，指定Trustee地址 (`token_configs`字段)

```shell
cat << EOF > /etc/trustiflux/attestation-aget.toml
[token_configs]

[token_configs.coco_as]
url = "http://127.0.0.1:8081/api/as"

[token_configs.kbs]
url = "https://127.0.0.1:8081/api"

...
EOF
```

修改完毕后，需要重启AA：

```shell
systemctl restart attestation-agent
```

若不方便修改配置文件，或想要在不重启AA的前提下动态配置Trustee地址，也可通过环境变量设置：

```shell
export TRUSTEE_URL=http://127.0.0.1:8081/api
```

**步骤三**：触发远程证明

```shell
# 直接进行远程证明：
attestation-agent-client get-token --token-type coco_as
# 或生成一个RSA密钥对，并绑定至远程证明证据中，再进行证明：
attestation-agent-client get-token --token-type kbs
```

上述命令会和Trustee交互，最终获取一个EAR格式的远程证明结果令牌（JWT标准Base64编码，有效期五分钟），包含对客户端环境的验证评估报告，和解析后的远程证明证据内容。

## 参考值

参考值字段命名的本质是远程证明策略指定的。
在默认策略（id: default）下，Trustee提供了一套标准的参考值字段命名，如下：

### 度量值

启动和文件摘要使用统一的参考值键名，必测文件清单按平台登记。

```json
{
    "measurement.grub.<algorithm>": ["<grub_digest>"],
    "measurement.shim.<algorithm>": ["<shim_digest>"],
    "measurement.initrd.<algorithm>": ["<initrd_digest>"],
    "measurement.kernel.<algorithm>": ["<kernel_digest>"],
    "measurement.kernel_cmdline.<algorithm>": ["<cmdline_digest>"],
    "aael.<platform>.required_files": ["<file_path>"],
    "measurement.file.<file_path>": ["<file_hash>"]
}
```

默认 EAR 策略从 `verified_boot` 读取启动度量，从 `verified_aael` 读取文件事件。新登记的五项启动参考值中，普通 TPM 使用 `SHA-256` 或 `SHA-1`，TDX 使用 `SHA-384`，海光 TPM 和 CSV v2 统一使用 `SM-3`。

已有 RVPS 配置无需修改。CSV 按组件优先使用旧键（如 `measurement.kernel.SM3`），只有查询结果为 `null` 时才使用 `measurement.kernel.SM-3`。旧键为空数组或摘要不匹配时，校验失败。海光 TPM 始终使用 `SM-3`。旧键删除或过期后，两种平台会共用该组件的 `SM-3` 列表。

为 CSV 登记新键前，先更新实际生效的证明策略。如果 `trustiflux-baseline` 跳过海光 TPM 启动值，需单独登记上述五项 `SM-3` 参考值。升级步骤见[启动度量与参考值](../attestation-service/docs/policy.md#boot-measurement-reference-values)。

OpenAnolis提供了一个简单易用的工具[cryptpilot](https://github.com/openanolis/cryptpilot)，用于对一个系统镜像一键计算出上述启动度量值的参考值（包括grub、shim、initrd、kernel、kernel_cmdline），具体方式参见文档[reference.md](./reference.md).

### Hygon TPM AK Credential 兼容路径

`Hygon TPM` 当前的 AK credential 接入方式与通用 TPM 保持一致，优先复用本地已经落地的 AK，而不修改 Trustee 现有的 `TPM PCA` 插件行为。

若 guest 侧存在如下条件：

- 环境变量 `KEYLIME_AGENT_UUID`
- 本地文件 `/var/lib/keylime/agent_data.json`

则 `Hygon TPM attester` 会优先从 `agent_data.json` 读取已激活的 AK（期望为 `SM2 + SM3`），直接使用该 AK 生成 quote，并在 evidence 中携带 `keylime_agent_uuid`。

随后，Trustee 侧 `Hygon TPM verifier` 会使用该 UUID 向 Keylime registrar 查询 AK/EK 信息，并校验：

- evidence 中的 EK 证书是否与 registrar 一致
- evidence 中的 AK 公钥是否与 registrar 中的 `aik_tpm` 一致

如果本地不存在可复用的 AK，`Hygon TPM attester` 会回退为临时生成新的 SM2 AK，仅完成主链路 quote 证明，不执行 registrar 绑定校验。此时默认策略无法确认海光 TPM 硬件、启动和文件度量。

普通 TPM 和海光 TPM 在生产环境中都应为验证器设置 HTTPS 的 `KEYLIME_REGISTRAR_URL` 和可信 CA 文件 `KEYLIME_REGISTRAR_CA_CERT`。仅在隔离测试网络中考虑 `TRUSTEE_TPM_ALLOW_INSECURE_HTTP_REGISTRAR=true`。明文响应可能被替换，默认策略会接受这种绑定，详见[注册服务的信任边界](../attestation-service/docs/policy.md#tpm-registration-and-transport)。

### SEV-SNP + SVSM vTPM 动态度量

当 SNP guest 使用 Coconut SVSM vTPM，且 guest 内核提供 `tpm_svsm` 与 TSM SVSM attestation ABI 时，Attestation Agent 会把 SNP 作为主证据、TPM Quote 作为附加设备证据，并把 AA 动态事件扩展到 vTPM PCR。

同一版本也兼容不带 SVSM 的纯 SEV-SNP guest：AA 只提交普通 SNP
evidence，Trustee 按既有 SNP verifier 校验证书链、报告签名、VMPL、TCB 与
`REPORT_DATA`。此时不会要求 `svsm_manifest`、TPM Quote 或 event log；只有同一
次 evaluation 同时出现 SNP 与 TPM evidence 时，才启用下面的组合绑定规则。

Trustee 在 Attestation Service 核心层验证这组组合证据，因此经 KBS、
直接访问 RESTful AS 或直接访问 gRPC AS 都遵循相同的安全语义：

1. 验证 VMPL0 SNP report 的签名、证书链和 challenge 绑定；其中 `REPORT_DATA = SHA-512(nonce || vTPM manifest)`。
2. 验证 SNP runtime data 覆盖的 TPM evidence 与本次提交给 AS 的 TPM evidence 完全一致，并确认两者使用相同的基础 runtime data，阻止替换或跨 guest 拼接证据。
3. 验证 manifest 中的 EK `TPMT_PUBLIC` 与 TPM evidence 携带的 EK 完全一致。
4. 验证 TPM Quote 的签名、nonce、PCR digest，并回放 UEFI 启动日志和 AA 动态事件日志，逐项比对 Quote 中的 PCR。

直连 RESTful AS 或 gRPC AS 时，应在同一个请求中提交 SNP、TPM 两条
`verification_requests`。SNP 的 structured runtime data 使用
`additional-evidence` 携带序列化后的 TPM evidence；TPM 的 structured runtime
data 则是去掉 `additional-evidence` 后的同一组基础字段。单独提交 SNP 或 TPM
证据的既有用法不受影响；只有同一次 evaluation 同时包含二者时才强制上述组合绑定。
生产环境应先通过 AS challenge API 获取签名 challenge，并把其中的 JWT 作为
`challenge_token` 放入这组基础 runtime data，使 AS 同时校验 challenge 的签名和有效期。

Keylime 是可选增强：没有 `keylime_agent_uuid` 时，上述主链路仍会完整执行；只有 evidence 提供 UUID 时，TPM verifier 才查询 registrar，并额外验证已激活 AK 与 EK 的绑定关系。SVSM vTPM 的 EK 通常没有厂商证书，因此该路径优先比较 registrar 的 `ek_tpm` 与 evidence 的 EK 公钥；物理 TPM 仍兼容 EK 证书比较。

### 平台特定

平台特定的证据字段内容已经在Trustee内部验证硬件证书和硬件签名时做过了一轮验证，确保其真实可信，如果想要在远程证明策略中对关注的字段再次做一次自定义的验证，就需要设置对应的参考值。

例如，若在远程证明策略中要求验证tdx xfam配置的值符合预期，即若策略中有如下一句：

```
input.tdx.quote.body.xfam in data.reference["tdx.xfam"]
```

则需要在参考值中设置如下字段：

```json
{
  "tdx.xfam": ["xxx"]
}
```

同理，若在 `Hygon TPM` 策略中要求验证 TPM 固件版本或 EK 证书签发方，则可使用如下形式：

```rego
input.hygontpm["quote.firmware_version"] in data.reference["hygontpm.firmware_version"]
input.hygontpm.EK_cert_issuer.OU in data.reference["hygontpm.ek_cert_issuer_ou"]
```

对应的参考值示例：

```json
{
  "hygontpm.firmware_version": ["12345678"],
  "hygontpm.ek_cert_issuer_ou": ["HYGON TPM EK CA"]
}
```

## 远程证明策略

远程证明策略，其本质上是一段用户可定制的代码，用于控制证据内容和参考值比对的具体要求：

### 输入内容

根据OPA策略引擎要求，输入有两类：input和data，在远程证明策略验证中，分别是如下内容：

- `input`：解析后的远程证明证据内容，即Attestation Result Token中的`submods.cpu0.ear.veraison.annotated-evidence`值
- `data` ：参考值Map


### 输出内容

包含四个维度（硬件、可执行程序、配置、文件系统）评估结果的信任向量

- "configuration"：描述系统配置的可信度，例如`kernel cmdline`等
- "executables"：描述系统可执行程序的可信度，例如`shim`、`grub`、`kernel`等
- "file_system"：描述文件系统的可信度，例如`rootfs`、自定义度量文件等
- "hardware"：描述硬件的可信度，例如TDX、TPM、CSV硬件属性等

### 默认 EAR 策略

每个维度单独评估。缺少证据或参考值不匹配时保留该维度的默认值。`0` 表示未作声明，KBS 根据资源策略决定是否允许取密。

| 维度 | 默认值 | 肯定值 | 评估内容示例 |
| --- | --- | --- | --- |
| `hardware` | 97 | 2 | 平台身份与硬件属性 |
| `configuration` | 36 | 2 | 安全策略位、内核命令行 |
| `executables` | 33 | 3 | 启动度量、应用度量 |
| `file_system` | 35 | 2 | 经验证的文件度量 |

**TPM 启动度量** 要求 PCR4 按顺序度量 shim、GRUB，允许在前面加上固定的 EFI 启动动作和分隔符。PCR9 依次度量 kernel、initrd。配置还要匹配同一组 PCR 中的 PCR8 命令行摘要。如果还度量了其他 EFI 应用或 GRUB 配置文件，普通 TPM 可以通过 `tpm.boot_profiles.<algorithm>` 登记 PCR4 和 PCR9 的完整有序摘要，海光 TPM 的额外布局仍需自定义策略逐项核对。

**海光 CSV** 需要在 RVPS 的 [`csv.profiles`](../attestation-service/docs/policy.md#hygon-csv-enrollment) 中登记批准的设备和虚机组合。序列号由客户端上报，必须同时核对验签后的 CEK 证书正文指纹、`vm_id` 和 `vm_version`。配置还要匹配同一条记录中的 `user_pubkey_digest` 和完整策略位，并且强制 `nodbg=1` 和 `noks=1`。请先升级验证器、登记参考值，再更新存量策略。

**文件度量** 适用于 TDX、TPM、海光 TPM 和 CSV v2。要求 `aael.<platform>.required_files` 非空，`verified_aael` 包含清单中的所有路径，且每条 `file` 事件的摘要均匹配 `measurement.file.<path>` 中的批准值。

TDX 和海光 TPM 的默认文件检查采用上述文件清单，替代原来的 `validate_cryptpilot_fde` 示例。清单只验证指定文件，不覆盖整个根文件系统。需要校验 Cryptpilot 根哈希的部署还应在策略中检查经验证的 `cryptpilot.alibabacloud.com` 域 `fde_rootfs_hash` 事件和批准的根哈希。

### 举例

下面是从default策略中截取的一段TDX机器的验证策略（完整默认策略见[attestation-service/src/token/ear_default_policy_cpu.rego](../attestation-service/src/token/ear_default_policy_cpu.rego)）：

```
package policy

import rego.v1

default executables := 33
default hardware := 97
default configuration := 36
default file_system := 35

executables := 3 if {
	validate_boot_measurements_uefi_event_log(input.tdx.verified_boot)
}

hardware := 2 if {
	input.tdx.quote.header.tee_type == "81000000"
	input.tdx.quote.header.vendor_id == "939a7233f79c4ca9940a0db3957f0607"
}

configuration := 2 if {
	# TDATTRIBUTES is little-endian and DEBUG is bit 0.
	regex.match("^[0-9a-f][02468ace][0-9a-f]{14}$", input.tdx.quote.body.td_attributes)
	input.tdx.quote.body.xfam in query_reference_value("tdx.xfam")
	validate_kernel_cmdline_uefi(input.tdx.verified_boot)
}

file_system := 2 if {
	validate_aael_file_measurements(input.tdx.verified_aael, query_reference_value("aael.tdx.required_files"))
}
```
