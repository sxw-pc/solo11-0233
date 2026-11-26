# 服务路由故障裁定台

基础设施 / 云原生离线业务系统。三个入口各自维护不同的业务对象、状态和持久化实体，不需要 Kubernetes 集群、云凭据或外部服务。Python 标准库和 SQLite 即可运行。

## 业务边界

- **端点登记**：`endpoints`、`observations`、`attestations` 和 `endpoint_leases` 保存端点身份、连续健康探针、证书地域与续租。隔离后的新代次登记或重签证书不能代替两次成功探针。
- **路由承诺**：`policies`、`route_plans`、`decisions` 和 `affinity` 保存版本化权重、容量快照、激活裁决和租户到端点的容量承诺。新规则只有在容量仍满足计划且代次递增时才替换现役规则。
- **排空与切换**：`sessions`、`session_members`、`failovers` 和 `moves` 保存排空会话、每个会话成员的目标端点、接管租约及幂等迁移。排空使源端点退出新路由；迁移消耗目标端点的可用容量。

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
- `cloudlab/__main__.py`：JSON fixture CLI、演示和证据报告。
- `tests/test_workflows.py`：正常、失败、跨系统状态和证据回放测试，运行时打印 `cloudlab.__file__`。

## 数据和恢复约束

1. 端点须同时有匹配地域的证书、有效租约和未隔离的健康状态才进入路由候选。连续失败探针使它隔离；重复登记或仅一次恢复探针不能绕过隔离。
2. 规则计划读取各地域端点的剩余容量。现役规则在新计划过期、容量不足或代次回退时保持不变；租户亲和与迁移后的会话都会消耗端点容量。
3. 排空先核对替代容量，再把源端点设为 draining。接管者须持有当前故障转移租约，每次迁移记录实际目标和成员；相同迁移 ID 重试复用结果，不重复占用容量。

这三个入口的业务结果分别可观察；只有持久化证据和相关实体的版本、身份一致，才能继续改变下游结论。

## 断电切换协议（power_meter / power_dispatch / power_recovery）

- `power_meter.capture` 仍按电源标签存原始采样，`power_dispatch.provisional_plan` 仍把各电源最新读数相加得到**临时**功率计划（事故原件：市电 100 瓦 + 电池 20 瓦 = 120 瓦）。这个数字不是可兑现承诺。
- `power_recovery.run(db, {'op': ...})` 在同一 SQLite 证据台上建立物理协议，所有命令都经 `audit_run('power_recovery')` 记录为 decision，可用 `power_recovery.replay(path)`（或 `store.replay(path, {'power_recovery': power_recovery, ...})`）在断电重启后逐表复演。

关键不变量：

1. 每条遥测绑定设备代次、独立电表、测量时刻（`observed_at`，区别于重发/入库时刻）和电气接线/供电馈线（`feed`）。同一馈线在 UPS 输入与电池输出两处的测量只计一次；停电时刻之前的馈线读数与旧代次重放不计入当前供电。
2. 市电隔离与反送电禁止只认真实的独立现场回执（`op='receipt', kind='isolation'|'anti_backfeed'`）。远程/控制台标签和“断开”字样不满足条件；标签“闭合”而现场回执为物理断开时，以现场为准。
3. 柴油发电机只按“启动成功回执 + 连续带载试验瓦数 + 实存燃料按窗口消耗”给能力，铭牌额定功率不能承诺整个停电窗；电池能力扣除温度系数、SOC 和已消耗电量时段，并以持续放电试验瓦数为功率上限。
4. 关键/可中断负载按当时有效合同区分；关键负载禁止切除。可中断负载必须有成功的切除执行回执才算真切除，失败尝试保持负载带电并使路线 B 阻断。客户通知区分 `delivered` 与 `bounced`，退信后须换通道送达；送达的服务状态快照及后续更正都入证据台。
5. 路线甲（隔离物证 → 柴发带载 → 独立母线，保全部 30 瓦）与路线乙（电池只保关键 12 瓦、真切除 18 瓦并通知、市电恢复后顺序接回）互斥：`select_route` 一旦锁定，另一条路线返回 `route_already_committed`。
6. 母线同一时刻最多一个电源。市电恢复只登记市电回归证明，不自动合闸；既有电源断路器缺少“已物理断开”回执时，任何并网/合闸返回 `paralleling_forbidden`（先断后合）。负载只有在各自的重合闸执行回执后才标记 `restored`；`handoff` 拒绝把仍处于 `shed` 的负载或未完成市电切换的现场结案。

测试 `tests/test_power_recovery.py` 覆盖：旧遥测/UPS 重放与同馈线去重、标签与实物相反、控制台/非独立回执无效、发电机启动失败、带载试验缺失、油量短缺、电池温降/SOC/已用电、半数负载切除失败、关键负载禁切、通知退信与更正、两路互斥、恢复市电瞬间防并列、顺序接回、服务路由接入，以及全流程文件库重启后的 `store.replay` 逐表核对。

