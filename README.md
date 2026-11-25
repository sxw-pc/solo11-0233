# 服务路由故障裁定台

基础设施 / 云原生离线业务系统。三个入口各自维护不同的业务对象、状态和持久化实体，不需要 Kubernetes 集群、云凭据或外部服务。Python 标准库和 SQLite 即可运行。

## 业务边界

- **端点登记**：服务端点及健康观测。决定端点是否可参与当前服务的流量集合；状态为registered 到 eligible 或 quarantined。持久化实体：endpoint、health_observation。端点资格改变路由可用集合和排空结论
- **路由承诺**：版本化流量规则与路由计划。决定请求应被分配到哪个健康区域；状态为draft 到 active 到 superseded。持久化实体：route_policy、route_decision。规则变动改变端点权重和排空安全门槛
- **排空与切换**：维护排空会话和故障转移令牌。判定可否将存量会话从目标端点撤出；状态为requested 到 draining 到 complete 或 blocked。持久化实体：drain_session、failover_lease。切换状态反馈端点隔离和下一轮路由计划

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

1. 区域 A 的探针健康但续租过期时不得接新请求；更新租约和连续成功观测后再纳入候选。 两个子系统的持久化结论相互改变。区域 A 的探针健康但续租过期时不得接新请求；更新租约和连续成功观测后再纳入候选。 失败或迟到事实保留可重算的阻断证据
2. 新规则将七成流量导向 B 区，但 B 区有效容量不足时维持旧版；端点补充后才原子激活。 两个子系统的持久化结论相互改变。新规则将七成流量导向 B 区，但 B 区有效容量不足时维持旧版；端点补充后才原子激活。 失败或迟到事实保留可重算的阻断证据
3. 维护排空与真实故障同发生，切换租约只给一个接管者；中断重试不得再次转移已完成的会话。 两个子系统的持久化结论相互改变。维护排空与真实故障同发生，切换租约只给一个接管者；中断重试不得再次转移已完成的会话。 失败或迟到事实保留可重算的阻断证据

这三个入口的业务结果分别可观察；只有持久化证据和相关实体的版本、身份一致，才能继续改变下游结论。
