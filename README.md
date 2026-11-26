# 服务路由故障裁定台

基础设施 / 云原生离线业务系统。三个入口各自维护不同的业务对象、状态和持久化实体，不需要 Kubernetes 集群、云凭据或外部服务。Python 标准库和 SQLite 即可运行。

## 业务边界

- **端点登记**：`endpoints`、`observations`、`attestations` 和 `endpoint_leases` 保存端点身份、连续健康探针、证书地域与续租。隔离后的新代次登记或重签证书不能代替两次成功探针。
- **路由承诺**：`policies`、`route_plans`、`decisions` 和 `affinity` 保存版本化权重、容量快照、激活裁决和租户到端点的容量承诺。新规则只有在容量仍满足计划且代次递增时才替换现役规则。
- **排空与切换**：`sessions`、`session_members`、`failovers` 和 `moves` 保存排空会话、每个会话成员的目标端点、接管租约及幂等迁移。排空使源端点退出新路由；迁移消耗目标端点的可用容量。

所有命令用 SQLite 的 IMMEDIATE 事务提交状态，并保存输入、输出、版本和顺序证据。拒绝也进入 evidence 台账；重复或迟到事件不能默默改写已经成立的承诺。业务表与台账可用 replay 命令从原始事件重建并逐表核对。

## 漏洞协调披露

`cloudlab/disclosure_reward.py` 在既有 `security_report`、临时 `reward_offers`、版本化 `policies` 和 evidence 台账之上，把下列身份分开持久化并通过 `run(db, {'op': ...})` 推进：

- 利用链与隔离复现：复现必须绑定策略 ID/generation、可执行请求序列、观察到的越权或修复后拦截结果，以及清理证明。
- 提交信封与时间证据：离线签收、在线台账、服务器时钟故障和伪造离线时间分别举证；优先级只采用核验后的可信时间，不采用指纹或入库顺序。
- 作者贡献、独立发现证据与共同授权：贡献按点数形成可追溯分账，撤回/恢复均为追加事件。
- 两种正式方案：`buyout_exclusive` 购买完整利用链的独占披露权（高奖池、研究者不得自行发表）；`limited_internal` 仅授予内部使用许可（低奖池、脱敏说明可在期限后发表）。
- 奖励资金状态：奖池分配、预提/代扣税、银行实付、退票/重付/追回和税务收据各有独立 ID；临时 offer 不是付款，同一利用链只能有一个生效结算。
- 客户通知、修复/回滚与公开：通知和送达只追加，客户公告不得含令牌、原始流量或利用细节；公开日期与延期、研究者发言权、补丁验证/回滚分别记录，回滚后必须重新验证才能发表。

`disclosure_reward.replay(path)` 会连同 registry、route、drain 和 disclosure 决策一起回放核对；`tests/test_disclosure_reward.py` 覆盖异编码同链、伪造离线时间、第三重复报告、客户数据误入附件、单方撤回、退票/重付、追回、补丁回滚、公开延期和全链路回放。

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
- `cloudlab/disclosure_reward.py`：利用链复现、共同作者权利、奖励实付/税务、客户公告与公开时点的可回放协调披露协议。
- `cloudlab/__main__.py`：JSON fixture CLI、演示和证据报告。
- `tests/test_workflows.py`：正常、失败、跨系统状态和证据回放测试，运行时打印 `cloudlab.__file__`。

## 数据和恢复约束

1. 端点须同时有匹配地域的证书、有效租约和未隔离的健康状态才进入路由候选。连续失败探针使它隔离；重复登记或仅一次恢复探针不能绕过隔离。
2. 规则计划读取各地域端点的剩余容量。现役规则在新计划过期、容量不足或代次回退时保持不变；租户亲和与迁移后的会话都会消耗端点容量。
3. 排空先核对替代容量，再把源端点设为 draining。接管者须持有当前故障转移租约，每次迁移记录实际目标和成员；相同迁移 ID 重试复用结果，不重复占用容量。

这三个入口的业务结果分别可观察；只有持久化证据和相关实体的版本、身份一致，才能继续改变下游结论。
