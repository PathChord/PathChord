# 管理配置同步来源

[English](sync.md) | **简体中文**

每个客户端使用独立的设备 Token。自托管时按[服务部署说明](../../sync/README.md#service-packages)配置 Docker 或 Workers。实例 Root Token 仅保留在管理主机上。通过私密渠道取得 HTTPS 来源地址、Namespace UUID 和限定范围的设备 Token。

## 连接与审核

启动角色，使用其本地控制套接字。将设备 Token 单独存入配置发现范围外的私有文件。替换示例 UUID、来源地址和路径。手动设置时默认使用手动同步。

```sh
source_id=673b8b39-c5a4-4e90-8175-9e3ab6b4e560
pathchordctl sync configure --source "$source_id" --origin https://sync.example.invalid --token-file /private/device-token
pathchordctl sync status --source "$source_id"
pathchordctl sync fetch --source "$source_id"
pathchordctl sync diff --source "$source_id"
```

如需自动检查，在配置新来源时增加 `--direction pull` 或 `--direction bidirectional`。启动时立即检查，之后默认每五分钟检查一次。可用 `--interval-seconds 90` 覆盖间隔。`push` 来源检查访问权、撤销及清单，不获取资源变更。轮询将变更暂存供审核，不签名、发布或批准对端。用 `sync status -o json` 查看轮询结果、最近成功检查及下次尝试的 Unix 时间戳。失去权限后先恢复访问，再对允许拉取的来源手动执行获取。

桌面、Android 和角色 Web 操作见[审核配置同步](configuration.zh-CN.md#审核配置同步)。批准对端前通过独立渠道比对指纹。邀请到期或兑换之前须保密。各设备分别确认初始 Owner 和可选 Recovery Key。

合并前审核整个组。缺少依赖时查看当前 Token 范围及本地过滤规则。验证通过前保留先前有效的配置图。检查角色是否需要重启。只提交预期变更，推送前审核目标。响应不确定时先查原回执再重试。代次冲突时获取当前状态并重新预览。

## 绑定本地代理凭据

独立 Ingress 收到的 TransitProxy 可要求提供 `spec.credentialsRef`。将凭据放入已有私有凭据目录。
使用 `sync diff` 中的标识创建私有 JSON 文件 `review.json`。将每个需要绑定的资源 UUID
映射至已有本地凭据名称，不得包含凭据值或路径。

```json
{
  "commit_id": "6d5d0fbc-fc37-45a1-b14b-2a11701f49d9",
  "group_id": "444018a0-6084-4dc6-98f4-03d9db563843",
  "credentials": {
    "4a99cf25-ba6a-4d29-98ba-1d0daba15342": "office-proxy"
  }
}
```

```sh
pathchordctl sync preview --operation review --source "$source_id" --file review.json
```

逐项检查 `binding_targets` 中的主机、端口、协议及 TLS 策略。确认目标后，使用相同的
`--source` 和 `--file`，加上响应中的 `--preview-id`，运行 `pathchordctl sync review`。
发生变更时重新审核。缺少凭据或目标未经审核时整组保持待处理。凭据名称及内容均不会发送到服务器。

## 迁移 Namespace

1. 暂停写入者和本地队列。独立保存信任和发件箱状态。记录最终 Epoch、Revision 及已验证 Checkpoint。无法确定最终头部时继续暂停来源，进入恢复审核。
2. 按[完整迁移步骤](../../sync/README.md#complete-migration)操作。通过独立渠道比对清单摘要。留存历史中可能仍有旧订阅 URL、凭据及待处理变更，须相应保护归档、暂存存储及备份。
3. 恢复写入前比较恢复后的头部及撤销。旧写入者保持离线。重新签发设备 Token，各客户端独立确认新来源、联网模式、共享和自动化选项。按新范围审核暂停的变更后再放行。

部分导出无法填补历史缺口。保留有冲突的副本供审核。参见[归档格式](../../openspec/specs/sync-server/spec.zh-CN.md#detailed-contract)及[恢复规则](../../openspec/specs/sync-trust/spec.zh-CN.md)。

## 删除 Namespace

先备份留存历史。在 Root 控制台选择 Delete Namespace，核对名称、UUID 和用量后输入 UUID 确认。
关闭对话框可取消。响应丢失时在原对话框重试。遇到 412 时刷新并重新审核。访问立即停止。
Node 在后台回收记录，Workers 使用定时清理触发器，清理完成前保持启用。备份及设备副本仍保留。
此操作无法删除冻结历史。

## 协调写入者切换

当两端均可达且支持切换 v1 时，先在空目标预留相同 UUID。暂停客户端，在已构建的 `sync` 目录使用独立的全范围 Admin 文件执行。每个方案使用全新日志路径。

```sh
node tools/handoff.ts "$source_id" /private/plan.json https://old.example.invalid /private/old-admin https://new.example.invalid /private/new-admin resume
```

每次批准前核对地址和历史。中断后用相同参数恢复。激活前可将 `resume` 替换为 `abort` 取消。任一端不可达时保持旧写入者封存。丢失旧写入者时先隔离，最终历史不确定时执行灾难恢复。每台设备独立审核新目标。

## 共享敏感值

服务器、获授权读取者和留存备份可能包含共享的全部值。签名不加密内容。在桌面设置的管理同步中展开敏感数据共享。各设备分别核对地址、类别及方向。使用 CLI 时将下例写入私有 `sharing.json`，核实警告后才用预览结果设置 `preview_id`。

```json
{"sharing":{"class":"proxy_credentials","direction":"send","enabled":true}}
```

```sh
pathchordctl sync preview --operation trust --source "$source_id" --file sharing.json
pathchordctl sync trust --source "$source_id" --file sharing.json --preview-id "$preview_id"
```

接收设备使用 `receive`。类别有 `proxy_credentials`、`subscription`、`headers`、`transport` 和 `authentication_identities`。订阅许可覆盖含 URL 的完整定义。在支持的 Ingress 上，两次本地审核输入均包含 `"accept_sensitive": true` 才能批准实际变更组。将 `enabled` 设为 false 停止后续共享。在原服务轮换已披露凭据。迁移后须重新许可。

## 在单台设备审核恢复

在桌面设置或活动 Android VPN 中选择来源的审核恢复。检查两个 Epoch、暂停投递、差异和拒绝记录。
选择稍后恢复可暂停来源。等效 CLI 操作使用该操作对应的预览 ID。

```sh
pathchordctl sync recover --source "$source_id" --action inspect
pathchordctl sync recover --source "$source_id" --action defer
pathchordctl sync recover --source "$source_id" --action defer --preview-id "$preview_id"
pathchordctl sync recover --source "$source_id" --action resume
```

用 `--page 1` 查看第二页。接受时先预览 `--action confirm`，审核新摘要，再携带对应的
`--preview-id` 重复操作。重新获取基线。等待验证时先恢复设备独立信任锚。
损坏的 Genesis 需要原始签名字节。对冻结的来源应另行登记新 UUID，不得重试发送旧提交。

## 恢复中断的大规模任务

发送前使用全范围 Admin API 检查 Namespace 下的 `/epoch-staging`。
核实支持的格式，按[协议](../../openspec/specs/sync-protocol/spec.zh-CN.md#分段延续编码)准备已审核清单。
使用旧 ETag 预留，私下保存返回的暂存 ETag 和请求 ID。中断后逐页比较描述符和原方案，
只上传缺失分段。遇到不匹配立即停止。激活一次后核验回执，各设备独立审核转换。重做前取消过期暂存。
