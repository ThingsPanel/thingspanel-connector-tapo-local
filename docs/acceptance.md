# P055 验收记录

| 阶段 | 状态 |
|---|---|
| 云端代码、配置、说明、候选安装和提交 bundle | 完成，Mac 清单与本地私有查重待补 |
| 合成 KLAPv2 authenticated peer 以及真实 loopback MQTT | PASS |
| 官方实际 v1.4.10 | CI harness 已准备（未执行、云 GitHub 无授权），不计通过 |
| P110/P110M/P115 真机具体固件 | 待验；只原生 KLAPv2，无更弱协议回退；不声称厂家保证 |
| 镜像与资源中心 | 未发布、无审批 ID |

9 项 Go tests（3 个型号布局合成子测试）：独立 HTTP 模拟服务器验证 exact SHA256 challenge proof 双向、错误凭据和错误 device proof 在 handshake2/任何读取前停止；真实 AES CBC PKCS7 加密、序列及响应签名校验、独立 Python hashlib/OpenSSL 固定向量、错误或短帧、auth/HTTP 失败、error_code、MAC/type/模型过滤、真实 0 与 mW/Wh scale、不虚构 lifetime counter；固定 read-only methods；真实 SDK 表单/发现及 fake management SDK Bearer + stable original ID binding/unbind、cycle/generation/错误恢复、凭据 cache 隔离、429 Retry-After 和不立即重试、allowlist/redirect；实际 loopback Mosquitto QoS1 telemetry/status。未测试真实 firmware、云服务、设备授权改动、控制或任何外部目标。go test -race/ vet/ build 与双架构 binary cross build，见 test-results。

实际 v1.4.10 gate 必须原版 Agent signed catalog、install enabled、真实 tenant API 对三种模拟布局完成 discovery、binding/current/history/online/unbind，严禁只跑 mock 或 health 就标真实平台验收。之后另行真机确认支持型号及原生授权协议，方可计划镜像和正式审批。

## 2026-12-28 Mac 恢复后复核

原任务清单 TP-819-v2 已逐条核实，此仓的两项来源、编号、免费策略及仓名均一致。已认证 GitHub 组织仓清单及开放 PR 查询、公开资源中心关键词复核均无重复；本机项目目录恢复前无同名项目。全新独立 checkout 核验 bundle SHA256，go test ./... 与 go vet ./... 均通过。当前仅只读 meter 功能，charger/curtailer 控制明确待办；无真机或正式发布验收。
