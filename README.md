# ThingsPanel TP-Link Tapo 本地 KLAPv2 只读采集

TP-819-v2 P055 免费基线；官方 Connector Kit service-go / SDK v1.1.0。仅支持设备原生提供、使用已有授权凭据的 **KLAP v2** 本地认证协议，P110/P110M/P115 电量监测布局。固定 read-only get_device_info / get_energy_usage。实现用户凭据唯一认证证明、校验设备身份、每个响应签名/序列/PKCS7、拒绝无认证回退。**不**猜测/尝试默认账号、空白凭据、替代密码，不自动降级 KLAPv1/旧 XOR/TPAP/AES，不连接云、不设置设备授权、不写控制、不扫描 LAN。

当前云端代码、合成协议测试、实际 loopback MQTT、race/vet/build 完成。官方实际 ThingsPanel v1.4.10 CI 仅已准备，未运行；各实际型号固件与真机待验、正式发布未执行。原始任务清单及 Mac 本地私有查重待重新连接核实：父代理已确认 P055 免费与仓名，拟对应 immutable evcc 的 charger/tapo、meter/tapo 原生本地 P-Series Smart Plug。不能用模拟结果声称真实设备可用或厂家认证。

## 授权、风险及配置

TP-Link [官方第三方兼容 FAQ](https://www.tp-link.com/us/support/faq/4416/) 说明此功能由物主自行选择、默认禁用，会增加账户/设备隐私与安全风险，不能保证第三方兼容。只有物主在设备/应用已授权相应集成、明确理解风险、确认当前固件原生允许 KLAPv2 后使用。我们不替用户改变设备设置或削弱安全机制；如不兼容或凭据失败停止采集，不建议降级或尝试替代认证。较新协议型号不在本任务范围。

服务接入字段：
- base_url：授权设备 HTTP(S) origin，不能填路径、密钥、query；禁止内网转发至其他地址及生产后台。HTTP 用 KLAPv2 应用层加密/认证，不能当作完全等价于 TLS；仅允许隔离授权设备网，支持可信 TLS 时优先标准证书 HTTPS，绝不跳过 TLS 验证。
- username、password：授权该设备的已配置凭据（可能关联 TP-Link 账户，属敏感数据），不在示例、URL、日志或设备级配置保存真实值。插件不测试其他账号密码；凭据不离开授权网段。凭据不匹配立即拒绝，等待较长退避，不尝试其他哈希或协议。
- third_party_authorized：必须明确 true，确认设备所有者已授权并允许原生第三方功能。expected_mac：可选但推荐填写实际设备已知 MAC，若身份不符拒绝。
- interval_seconds 默认 60（30..86400）；timeout_seconds 默认 10（1..30），整轮握手和两条读请求共用超时，不持续尝试凭据。
- 托管环境必须运维设置 TAPO_ALLOWED_CIDRS 精确获准设备 /32 或专属设备网段；禁止 /0、link-local、multicast、unspecified；DNS 所有解析地址检查、固定校验后连接，HTTP 禁代理和跳转，用户不能提供任意请求方法或 URL path。独立本地模拟默认仅 loopback。此进程 allowlist 不是 tenant 隔离；真实平台各租户的网络、回调及 broker ACL 必须独立授权，不能向不受信任租户开放通用设备目标。SDK discovery GET voucher 可能携带密码，请平台内部限制访问、过滤 query 日志。

## 设备识别及字段

已完成认证后识别 P110 / P110M / P115 的合法 model、MAC 和 device_on，若报告 type 则必须为 SMART.TAPOPLUG 家族。非计量 P100、非本型号、新安全协议及能量字段异常均不假装支持。单插座一个设备，原始发现号根据 MAC hash 固定，与 IP、密码轮换和平台分配的 namespaced svc- 设备号独立。protocol_config 仅 remote_id（MAC）、device_number（原始发现号），MQTT topic 使用平台实际 ID 和每设备 token。凭据、URL 与配置仅在接入点，从管理接口对账；协议配置不能覆盖凭据。

| 物模型 | 协议字段 | 单位 |
|---|---|---|
| output | get_device_info.device_on | 只读 1=on,0=off |
| active_power | get_energy_usage.current_power /1000 | W |
| today_energy | today_energy /1000 | kWh，设备当日统计 |
| month_energy | month_energy /1000 | kWh，设备当月统计 |

不将日/月计数器伪造为生命周期累计电量，也不把负功率取绝对值或任造方向。源功率符号保留；真实零保留。缺失、null、非法计数、设备 error_code 缺失/非零、响应签名不匹配、超时或认证错误，轮次失败不产生测量。错误 offline，下次有效采集恢复；429/503 Retry-After；凭据拒绝 5 分钟以上退避（不自动换密码或降级）。缓存受精确配置/凭据隔离和有界限制；解绑/凭据轮换时移除旧 generation 与 MQTT 会话。observed_at 表示 collector 本轮 UTC 起点，非设备硬件时间。

## 本地合成验证
```bash
go test -v ./...
go test -race ./...
go vet ./...
go build ./...
# 终端 A: 合成 SHA-256 challenge / AES encrypted RPC peer, only loopback
go run ./cmd/mock-service
# MOCK_MODEL=P110M 或 P115 可选合成布局
# 终端 B: 不设置实际平台
CONNECTOR_SERVICE_IDENTIFIER=tapo-local CONNECTOR_INSTANCE_ID=local-demo \
 CONNECTOR_LISTEN_ADDR=127.0.0.1:19001 TAPO_ALLOWED_CIDRS=127.0.0.1/32 go run .
# 终端 C
curl -fsS http://127.0.0.1:19001/health
curl -fsS --get http://127.0.0.1:19001/api/v1/plugin/device/list \
  --data-urlencode "voucher@examples/tapo-fixture-voucher.json"
```
示例凭据仅合成测试使用，不是设备默认值。

候选安装文件仅说明官方签名 catalog/本地 image ID 结构；需实际受管 runtime identity、broker ACL、授权网络；此处镜像地址与 ID 均占位，不可发布。平台验收要求官方 1.4.10 原版 Agent 真实 install enabled、租户真实发现/绑定/实时/历史/在线/解绑；真实固件试验另行。详见 [验收记录](docs/acceptance.md)、[查重与来源](docs/source-dedup.md)。继承 P001 Apache-2.0 范围、SDK v1.1.0 真实权利人 grant 与第三方 notices 保留；P055 当前只读免费基础的 ThingsPanel 自有新增代码已明确采用 Apache-2.0；第三方许可保留，市场发布与真机测试另行。

## 1.0.1 原版目录兼容性测试候选（非正式发布）

仅测试独立分支，不改变已审批 1.0.0 镜像或正式目录。按原版打包器要求使用 UID/GID 65534:65534，运营方必须显式填写 TAPO_ALLOWED_CIDRS 精确批准的设备目标 CIDR，无默认值、拒绝 /0，未配置时不启动托管插件。隔离实验台经官方 API 显式提供 fixture CIDR，非生产默认配置。Go 业务源代码不变。正式目录白名单扩展、签名与平台发布须另行验证。
