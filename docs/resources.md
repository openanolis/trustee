# 资源管理和资源策略

## 资源管理

### 简介

Trustee除远程证明外，一个重要的功能是基于远程证明结果和密钥，进行机密资源数据的分发。例如，当某个TEE实例需要获取关键数据的解密密钥时，即可以将该解密密钥视作机密资源，上传至Trustee中，并在TEE实例中访问Trustee进行远程证明，在远程证明通过后将资源通过加密信道下载到本地。

#### 方法

**步骤一**：在Trustee中上传机密资源

调用Trustee API:  `POST /api/kbs/v0/resource`s , 将机密资源上传到Trustee中指定路径保存，例如将资源数据`"12345"` 上传到指定的路径 `my-repo/my-type/my-tag`中：

```shell
curl -k -X POST http://<gateway-host>:<port>/api/kbs/v0/resource/my-repo/my-type/my-tag  \
     -H 'Content-Type: application/octet-stream' \
     -H "Authorization: Bearer <token>" \
     -d "12345"
```

注意：路径必须是三段式的 `仓库名/类型名/标签`

上传完成后，可以在Trustee中对资源进行增加、删除、修改等操作（调用相关API）

**步骤二**：在机密/可信实例中安装机密数据客户端（confidential data hub）

```shell
yum install confidential-data-hub
```

**步骤三**：设置环境变量指定Trustee地址以供机密数据客户端读取

```shell
# IP地址设置为Trustee真实部署地址
export TRUSTEE_URL=http://127.0.0.1:8082/api
export AA_KBC_PARAMS=cc_kbc::$TRUSTEE_URL
```

**步骤四**：调用confidential data hub命令行工具获取资源

例如，使用如下命令获取步骤一中上传到`my-repo/my-type/my-tag`路径的资源：

```shell
RUST_LOG=off confidential-data-hub get-resource --resource-uri kbs://my-repo/my-type/my-tag | base64 -d
```

上述命令会将资源数据打印到终端上。

**步骤五**：审计资源获取记录和远程证明记录

在步骤四中，`confidential data hub`会首先调用AA进行密钥生成和远程证明，获得一个kbs的远程证明token（绑定了一个新生成的tee密钥对），再调用Trustee下载加密资源并解密。通过Trustee的资源请求审计API，可以查看资源获取记录和相关的远程证明记录。

## 资源策略

与远程证明策略类似，资源策略本质上也是一段用户可定制的代码，其功能用一句话概括来说就是“控制什么样的资源可以向什么样的客户端环境发放”

### 输入内容

根据OPA策略引擎要求，输入有两类：`input`和`data`，在资源策略验证中，分别是如下内容：

- `input`：远程证明结果令牌的Body Claims
- `data` 包含插件名和资源路径，例如 `{ "resource-path": "resource/my-repo/my-type/tag" }`

### 输出内容

输出是否允许此次资源请求通过（true or false），例如`{ "allow": "true" }`

### 执行逻辑

资源策略根据 `input` 中的证明结果和 `data` 中的请求路径决定是否允许客户端读取资源。

[默认资源策略](../kbs/src/policy_engine/opa/default_policy.rego)检查 `cpu0`，拒绝 `SYSTEM` 软件证据。

- SGX 读取单个资源时，要求受信 AS 使用 [默认 SGX 规则](../attestation-service/docs/policy.md#intel-sgx-enclave-appraisal)核对 RVPS 的 `sgx.mr_enclave`，并将取密公钥绑定到证明。KBS 要求 `hardware=2`、`configuration=2`、`executables=3` 和明确的 `file-system=0`。该例外仅适用于 `resource/<repo>/<type>/<tag>`。
- 其他平台要求 `configuration`、`executables`、`file-system`、`hardware` 四项均为 2 到 31 的整数。基础 SNP 的文件系统声明是 `0`，只需要硬件和启动度量的 SNP 资源应配置独立的策略并检查已批准的 `snp.measurement`。

默认策略允许所有通过验证的 SGX Enclave 读取它覆盖的所有密钥。需要隔离时，在同一份策略中按资源路径限制允许的 `MRENCLAVE`。
KBS 应设置 `insecure_key = false` 并配置受信 AS 证书。客户端 `inject-resource` 独立检查四项声明。

升级已有实例时，通过管理接口更新并读回生效的 AS 和 KBS 策略。
默认策略仅在策略文件或共享存储中的策略不存在时初始化。按旧基线摘要识别需要迁移的实例，逐份审核定制策略。
切换后用新签发的证明验证实际资源访问，并按已配置的 EAR 有效期处理存量令牌。
