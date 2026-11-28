# 服务路由故障裁定台

基础设施 / 云原生离线业务系统。三个入口各自维护不同的业务对象、状态和持久化实体，不需要 Kubernetes 集群、云凭据或外部服务。Python 标准库和 SQLite 即可运行。

## 业务边界

- **端点登记**：`endpoints`、`observations`、`attestations` 和 `endpoint_leases` 保存端点身份、连续健康探针、证书地域与续租。隔离后的新代次登记或重签证书不能代替两次成功探针。
- **路由承诺**：`policies`、`route_plans`、`decisions` 和 `affinity` 保存版本化权重、容量快照、激活裁决和租户到端点的容量承诺。新规则只有在容量仍满足计划且代次递增时才替换现役规则。
- **排空与切换**：`sessions`、`session_members`、`failovers` 和 `moves` 保存排空会话、每个会话成员的目标端点、接管租约及幂等迁移。排空使源端点退出新路由；迁移消耗目标端点的可用容量。
- **边缘双向结算**：`settle_readings`、`settle_nat`、`settle_flows`、`settle_usage`、`settle_receipts` 与 `settlements`、`settle_vouchers`、`settle_invoices`、`settle_assets`、`settle_resolutions`、`settle_payments` 保存物理计数器代次、NAT/会话证据、流量身份与双向账目。物理字节按设备代次与计数器区间求并集，一段字节只进一次线路商账；租户费用只计在所有相容 NAT 解释中唯一归户且客户已签收的流量，歧义、未签收、未归户字节显式留在平台或保底方账上，绝不用代理标签或均摊决定归属。

所有命令用 SQLite 的 IMMEDIATE 事务提交状态，并保存输入、输出、版本和顺序证据。拒绝也进入 evidence 台账；重复或迟到事件不能默默改写已经成立的承诺。业务表与台账可用 replay 命令从原始事件重建并逐表核对。

## 快速运行

在仓库根目录执行：

```sh
python -m cloudlab demo --db demo.sqlite
python -m cloudlab report --db demo.sqlite
python -m cloudlab replay --db demo.sqlite
python -m unittest discover -s tests -v
```

单独执行一个子系统的 fixture：

```sh
python -m cloudlab registry --db isolated.sqlite --fixture fixtures/registry_ok.json
python -m cloudlab registry --db isolated.sqlite --fixture fixtures/registry_fail.json
```

每个入口提供 *_ok.json 和 *_fail.json。若步骤需要上游承诺，先在同一个数据库依次执行前置入口；demo 展示三者的完整顺序。CLI 返回 decision 和具体阻断 reason。重新演示时使用新的数据库文件，避免幂等键与旧实验相撞。

## 代码导航

- `cloudlab/store.py`：SQLite 初始化、事务、原始输入与决策证据、回放逐表核验。
- `cloudlab/registry.py`：服务端点及健康观测 的业务状态机和独立命令。
- `cloudlab/route.py`：版本化流量规则与路由计划 的业务状态机和独立命令。
- `cloudlab/drain.py`：维护排空会话和故障转移令牌 的业务状态机和独立命令。
- `cloudlab/edge_meter.py`：采录代理页并对单端点按页总字节开临时线路商费用。
- `cloudlab/edge_settlement.py`：物理出口与租户收费的双向结算，含区间并集计量、NAT/亲和归户、准备金/保底方两套授权处置、追加追收与冲回。
- `cloudlab/__main__.py`：JSON fixture CLI、演示和证据报告。
- `tests/test_workflows.py`：正常、失败、跨系统状态和证据回放测试，运行时打印 `cloudlab.__file__`。
- `tests/test_edge_meter.py`：采录页与临时线路商费用测试。
- `tests/test_edge_settlement.py`：端口复用、跨页/重启/迁移重叠计量、排空中断、迟到签收、两套处置、追收冲回、付款后更正与全量事件回放测试。

## 数据和恢复约束

1. 端点须同时有匹配地域的证书、有效租约和未隔离的健康状态才进入路由候选。连续失败探针使它隔离；重复登记或仅一次恢复探针不能绕过隔离。
2. 规则计划读取各地域端点的剩余容量。现役规则在新计划过期、容量不足或代次回退时保持不变；租户亲和与迁移后的会话都会消耗端点容量。
3. 排空先核对替代容量，再把源端点设为 draining。接管者须持有当前故障转移租约，每次迁移记录实际目标和成员；相同迁移 ID 重试复用结果，不重复占用容量。
4. 物理出口按设备代次与单调计数器区间求并集计量：跨页重读、断电归零、迁移期两台代理的重叠读数都只让一段字节进一次线路商账；同代次内的计数器回退被拒绝。用量总和超过已证明物理字节时拒绝结算。
5. 租户费用只认在全部相容 NAT/会话解释中唯一归户、且客户已签收的流量。NAT 端口复用产生的歧义字节不靠代理标签、五元组去重或均摊判定，而是留作平台待追收资产（准备金案）或保底方争议份额（保底方案），并以未分配差额把两张账调平。
6. 处置选择与付款回执都是不可改写事件，重放只执行已选定的那一案，不会两案并做，也不会对线路商二次付款。后续 NAT/会话补证只能追加追收发票、保底退款或贷项冲回，原始线路商凭证、客户发票和已确认付款原样保留。

这四个入口的业务结果分别可观察；只有持久化证据和相关实体的版本、身份一致，才能继续改变下游结论。
