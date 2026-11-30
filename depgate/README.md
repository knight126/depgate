# 服务依赖发现与门控策略生成系统

版本 1.0.2 · Python 3.10 或更高版本 · 仅使用标准库 · Windows / Linux 命令行

本系统实现《日志语义与流量约束下的网络微服务推断方法》v1.5 的单窗口发现流程，并将确认依赖编译为可审查的 Kubernetes NetworkPolicy。输入包括服务身份、网络观测、应用日志和目标服务的业务操作登记表。交付包内含源码、冻结模型、真实窗口的脱敏数据、测试及已生成的审查报告。

## 十分钟验收

解压后进入含本文件的目录。直接打开 `review-native/report.html` 可审查已生成的结果。要从采集数据重新计算，请运行以下命令。运行不需要联网、集群凭据或安装依赖。

```shell
python depgate.py import-native --batch examples/native-window --window b1-t000 --out runs/window-input
python depgate.py run --input runs/window-input/input.json --out runs/window-result
python -m unittest discover -s . -p "test_*.py" -v
```

打开 `runs/window-result/report.html`，按状态筛选，展开一条边可查看证据、来源记录及对应策略名称。相同输入可重复执行。变更输入后请使用新的输出目录，以保留前后两版结果。

**真实窗口验收值**。在 QYMH 的 `qymh-policy-test` 命名空间中，6 次请求形成 5 条有向候选边。

| 调用方 | 目标服务 | 目标端口 | 判定 | 业务门控输出 |
|---|---|---|---|---|
| ruoyi-gateway | ruoyi-auth | TCP 9200 | 确认 | 出站、入站各 1 条 |
| ruoyi-auth | ruoyi-system | TCP 9201 | 确认 | 出站、入站各 1 条 |
| ruoyi-ui | ruoyi-gateway | TCP 8080 | 待判定 | 保留网络证据，待补充网关日志 |
| redis | ruoyi-auth | TCP 9200 | 排除 | 登记为健康检查，保留审计记录 |
| redis | ruoyi-system | TCP 9201 | 排除 | 登记为健康检查，保留审计记录 |

该样例是 RuoYi-Cloud 受控实验中的单个窗口。原始采集包含多个位置对同一请求的观测。适配器按端点、端口和 TCP 请求序号归并重复观测，再和请求生命周期日志关联。样例以稳定别名替换 IP、Pod 和请求标识等字段，保留用于关联的相等关系。源文件哈希、窗口内原始行号及字段投影方式见 `examples/native-window/provenance.json`。

## 接入现有系统

| 已有数据 | 入口 | 适用场景 |
|---|---|---|
| QYMH 批次中的 DeepFlow L7、RASP、服务清单、注册表和窗口 | `import-native` | 从采集记录生成候选、关联日志并计算四维证据 |
| QYMH 的 combined-v3 实验归档 | `import-archive` | 从归档 RPC 计数和已归属特征重算判定，复核论文结果 |
| QYMH socket 采集器的 inventory、runtime-flows | `import-flow` | 从窗口聚合计数发现候选。仅有计数时，候选保持待判定 |
| 自有系统的事件级服务调用与日志 | `run --input` | 按下表提供标准化 JSON，直接执行关联和推断 |

从工程根目录取得文件路径后，可在本包目录执行下面的命令。示例中的相对路径适用于本包位于工程根目录的 `depgate` 子目录时。

```shell
python depgate.py import-archive --root ../outputs/real_scaled_capture_20261026/combined-v3 --window b1-t000 --out runs/archive-input
python depgate.py run --input runs/archive-input/input.json --out runs/archive-result
python depgate.py import-flow --inventory ../experiment-1-dependency-completeness/raw/inventory/k8s-inventory.json --flow ../experiment-1-dependency-completeness/raw/flows/formal-01-query/runtime-flows.json --out runs/flow-input
python depgate.py run --input runs/flow-input/input.json --out runs/flow-result
```

`import-native` 处理已采集的 TCP 请求。为服务接入日志时，把与包内示例同格式的请求起止事件保存为 `<服务名>-rasp-events.json`，在批次的 `SHA256.json` 中登记文件摘要，并在 `operation-registry.json` 中登记操作。程序按服务清单匹配并校验日志文件，`provenance.rasp_log_files` 记录各服务的文件名，缺少文件的服务显示为 `null`。代理链路通过 trace、父 span、端口、请求方法、路径和时间定位物理调用。原生导入与已归属特征回放使用 5 秒关联窗。

观测到 Pod 地址时，日志发出 Pod 必须与目标实例一致。只观测到 Service IP 时，程序使用清单中的 TCP 端口映射。数字目标端口和目标 Pod 均可唯一确定时才关联，命名端口或多副本归属不明的观测留待复核。缺少请求 ID 的开始日志仍可凭套接字、路径和时间提供部分业务证据。请求完成依赖唯一兼容的结束日志。

### 标准化事件接口

完整示例见 `examples/events.json`。一个 JSON 对应一个观察窗口，网络和日志使用同一秒级时钟。

| 字段 | 填写方法 |
|---|---|
| `window_id` | 窗口标识。合并多来源输入前先对齐观测范围 |
| `services` | 每项含 `id`（命名空间/服务）。门控使用 `selector` 标签字典和 `pod_ports` 中已核实的协议、Pod 端口 |
| `network` | 每项含唯一 `id`、`src`、`dst`、`protocol`、数字 `port`。用于策略时，端口必须是后端 Pod 实际目标端口；事件可带 `time`、`request_id`，`count` 默认为 1 |
| `identities` | 可选。记录实例端点 `endpoint`、归属 `service` 和有效区间 `[start, end)`。网络事件可用 `src_endpoint`、`dst_endpoint` 提供实例，由程序按事件时刻解析 |
| `logs` | 日志项用唯一 `id`，按可观测事实提供 `caller`、`callee`、`operation`、`outcome`、`time`、`request_id` 和 `source`。可附协议、目标端口消除歧义。缺失字段可省略或置空 |
| `operations` | 按目标服务登记 `business` 和 `nonbusiness` 两个互斥操作集。通用入口按操作名称精确匹配；原生适配器支持注册表中的路径段模板 |
| `verification_exhausted_edges` | 可选。每项包含边四元组字段和独立核验来源 `source`。供启用非零下阈值的模型使用 |
| `archived_evidence` | 已归属证据的受信输入，由适配器生成。每条须绑定已观测的 `network_id`，并包含四维特征、硬排除原因、完整性和来源；普通事件接入使用 `logs` |

到达证据认可 `received`、`processed`、`success` 和 `business_failure`。明确未到达可使用 `connection_refused`、`explicit_not_arrived`。调用方超时或结果缺失保留为未知。标准事件入口支持 TCP、UDP 和 SCTP。聚合 socket 文件缺少逐请求时间和标识，后续如需确认，应补入与日志对应的事件级网络观测。

### 证据更新

```shell
python depgate.py run --input examples/events.json --out runs/before
python depgate.py run --input examples/events.json --logs examples/extra-logs.json --out runs/after
```

这是合成接入样例。第一次运行，8080 的业务调用被确认，9090 待判定，监控检查被排除。补充 9090 的目标服务执行日志后，该端口被确认，策略对象从 2 个增至 4 个。两次结果独立保存，可核查原始依据和变更后的结论。

## 判定与规则生成依据

候选边按源服务、目标服务、协议、目标端口聚合。一次观测即可进入候选集合。程序根据对象一致性、业务操作、目标可达性和时间邻近性评分。确认需要同一次请求的完整证据达到阈值。具有相同请求 ID、唯一归属和兼容字段的标准事件日志可以互补。同一请求出现矛盾时记录冲突，其他独立请求仍可确认依赖。排除需要观测覆盖完整，且所有关联证据都有硬排除原因，或独立核验完成且分数低于下阈值。

审查报告展示确认依据、阈值、冲突及未覆盖的网络记录。单事件按网络记录计数，归档聚合行按已关联的不同请求 ID 计数。socket 输入使用观测连接数，不能据此换算请求数。重新训练时，`--split-mode application` 要求各划分文件提供不同的 `application_id`，同应用时序实验使用 `single-application-temporal`。

`model.json` 为现有 QYMH 单应用时间划分实验的冻结模型，确认阈值为 0.95，下阈值为 0。分数衡量证据强度。新环境可用 `--model` 指向兼容的 `semantic-weights-v1` 模型。只有标准事件的关联窗口可通过 `--delta` 调整。

门控编译器检查状态、两端选择器是否明确、同命名空间内是否可能重叠，以及协议和目标 Pod 端口能否唯一匹配。检查通过后，每条确认边生成源 Pod 的 Egress 和目标 Pod 的 Ingress，允许的对端同时受命名空间与 Pod 标签约束。阻止生成的原因逐边保存在门控审计中。

**部署边界。** 交付物是业务放行候选清单，生成命令只读本地输入。实际下发后，第一条选中某 Pod 的策略就可能使相应方向进入隔离状态；多份适用策略的放行范围取并集。部署方需在目标集群核对 CNI 支持、标签与目标端口、已有规则、DNS、探针及其他运维通路。服务端结构校验可在有权限的目标环境中执行 `kubectl apply --dry-run=server -f runs/window-result/networkpolicies.json`；连通性需要另行回放验证。[Kubernetes NetworkPolicy 文档](https://kubernetes.io/docs/concepts/services-networking/network-policies/)

## 输出与复核

| 文件 | 用途 |
|---|---|
| `report.html` | 浏览器离线审查候选、证据和策略 |
| `dependencies.json` | 服务节点和确认边，供其他系统读取 |
| `evidence.json` | 全部候选、分数、证据 ID、原因、未解析或歧义记录 |
| `gate-audit.json` | 四元组到策略对象或暂缓生成原因的对应表 |
| `networkpolicies.json` | Kubernetes v1 List，内含 networking.k8s.io/v1 NetworkPolicy |
| `summary.json` | 窗口统计、参数、模型和输入哈希、采集来源 |

`archive-parity.json` 保存论文归档的一致性验收。1,000 个窗口反复观测 4 条不同的实验边，合计 4,000 个“窗口 × 边”判定；状态、分数、原因各有 4,000 项与参考输出一致。该检验使用已归属特征，衡量软件回放一致性。它与以上从原始采集开始的单窗口验收分别执行。持有完整工程归档时可以复算：

```shell
python verify_archive.py --root ../outputs/real_scaled_capture_20261026/combined-v3
```

## 源码导航

`depgate.py` 提供统一命令入口及结果发布；`engine.py` 处理身份映射、事件关联及边级判定；`semantic_dependency.py` 保留已有语义评分与训练逻辑；`native.py` 和 `adapters.py` 接入现有采集资料；`policy.py` 编译规则；`report.py` 生成审查页面。每次运行以一个窗口为单位，历史由各次结果目录保存。交付范围为离线发现、复核和策略生成。
