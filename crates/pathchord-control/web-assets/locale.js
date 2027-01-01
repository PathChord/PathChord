const zh = {
  "Confirm the fingerprint independently before granting access.":"请独立核实指纹，再授予访问权限。",
  "Discard staged deletion":"撤销待提交的删除","Discard local edits":"放弃本地修改","Saved configuration":"已保存配置版本","Active configuration":"生效配置版本",
  "Configuration sync":"配置同步","Review each Namespace separately. Use a trusted client for invitations and signing.":"请分别审核各个 Namespace。邀请和签名需要使用可信客户端。",
  "Pending changes":"待处理变更","History":"历史记录","Fetch":"获取更新","Pull":"拉取","Review group":"审核变更组","Merge edits":"合并修改","Restore locally":"在本地恢复","Keep locally":"转为本地资源","Rebind group":"重新绑定变更组","Detach source":"解除同步来源","Push":"推送","Cancel commit":"取消提交","Commit local edit":"提交本地修改",
  "The source changed. Review again.":"来源已更改，请重新审核。","This group includes an explicit deletion.":"此变更组包含明确删除操作。","Keep exclusive configuration locally and remove grants from this source.":"将此来源独有的配置保留在本地，并移除此来源的授权。","Stop synchronization for this resource. Existing trust decisions remain.":"停止同步此资源。保留现有信任决定。","Send only this commit to the selected Namespace.":"仅将此提交发送到所选 Namespace。","Create an unsigned local commit.":"创建未签名的本地提交。","Local edits":"本地修改","Shared":"共享资源","No changes":"暂无变更","Revision":"修订版本","Incomplete group. Review the source filters.":"变更组不完整，请检查来源筛选条件。","No sources. Add a Namespace with pathchordctl sync.":"暂无同步来源，请使用 pathchordctl sync 添加 Namespace。","Uploads paused":"上传已暂停","Staged":"已暂存",

  "Local listener draft":"本地监听器草稿","Listener ID":"监听器 ID","New loopback listener":"新建回环监听器",
  "Configuration":"配置","Download YAML":"下载 YAML","Port":"端口","Listener ID already in use":"监听器 ID 已被占用",
  "Downloads stay on this device. Review the YAML in your Ingress configuration and validate before restarting. The console cannot apply listener changes.":"仅下载到本机。请将 YAML 合并到 Ingress 配置，核对并校验后重启。控制台无法直接应用监听器修改。",
  "Replace only bind under the selected listener’s spec. Keep authentication and other fields.":"仅替换所选监听器 spec 下的 bind，保留认证及其他字段。",
  "New loopback listener without authentication. Any local user can connect.":"新建的回环监听器未启用认证，本机所有用户均可连接。",
  "Save request JSON":"保存登记请求 JSON",
  "Copy connection card":"复制连接卡","Clipboard unavailable. Save the JSON file instead.":"剪贴板不可用，请保存 JSON 文件。",
  "How to connect an Ingress device":"如何接入 Ingress 设备？",
  "Ask the owner for the public request from Ingress → Egress. Never request a private key.":"请设备持有人从 Ingress 的「Egress」页提供公开登记请求。切勿索取私钥。",
  "Choose Add device. Import a request file or QR image, or enter the ID and fingerprint. Verify both independently before choosing Enroll.":"点击「添加设备」，导入登记请求文件或二维码图片，也可手动填写设备 ID 和指纹。独立核验两者后再点击「登记」。",
  "Choose Connection card and enter an endpoint reachable from Ingress. Share the card and confirm the server fingerprint separately.":"选择「连接卡」，填写 Ingress 可达的端点。将连接卡发给设备持有人，另行核对服务器指纹。",
  "For a pending invitation, verify the device under Pairing invitations and approve or reject it there.":"收到邀请申请时，请在「配对邀请」核验设备并批准或拒绝。",
  "Device enrolled. Give the owner a connection card to import on Ingress.":"设备已登记。请将连接卡交给设备持有人，在 Ingress 上导入。",
  "Create connection card":"生成连接卡",
  "Copy device ID":"复制设备 ID","Copy fingerprint":"复制指纹","Copy authorization command":"复制授权命令",
  "Copied":"已复制","Copy the selected text manually.":"请手动复制选中的内容。",
  "The Egress Web console is disabled by default. Use these steps only if the administrator has enabled it.":"Egress 默认不开启 Web 控制台。仅在管理员已启用时使用以下步骤。",
  "On the Egress host, replace the example IDs and fingerprint. Verify the service, device ID and full fingerprint independently before running the command. It grants access immediately.":"在 Egress 主机上替换示例中的 ID 和指纹。请先独立核对目标服务、设备 ID 和完整指纹，执行命令后会立即授权。",
  "How do I authorize this device?":"如何在 Egress 上授权本设备？","Web console (optional)":"Web 控制台（可选）","Command line":"命令行",
  "On Egress, open Devices → Add device. Verify the ID and fingerprint independently, enroll the device and return a connection card.":"在 Egress 上打开「设备 → 添加设备」，独立核验 ID 和完整指纹，登记后将连接卡交给 Ingress。",
  "Run on the Egress host only after verifying the service and device. This grants access immediately. For a custom endpoint add --socket PATH after pathchordctl.":"在 Egress 主机上核对目标服务和设备后再执行。该命令会直接授权。使用自定义控制端点时，在 pathchordctl 后加 --socket 路径。",
  "Replace the example endpoint with an address reachable from Ingress.":"请将示例端点替换为 Ingress 可达的地址。",
  "On desktop Ingress, open Egress → Open card or invitation. Verify the ID, endpoints and full fingerprint. Review Routes and check Sessions and Paths.":"在桌面 Ingress 上打开「Egress → 打开连接卡或邀请文件」，核对 ID、端点和完整指纹。检查路由、会话和路径。",
  "Local alias (optional)":"本地备注（可选）",
  "Invalid display name":"名称不能为空，不能包含控制字符，最长 256 个 UTF-8 字节。",
  "Duplicate display name":"当前命名空间中已有同名规则，请换一个名称。",
  "Device enrollment":"设备登记","Connection card JSON":"连接卡 JSON","Review card":"核对连接卡",
  "Saved servers. Check Sessions for connectivity.":"已保存的服务器。请在会话页检查连接状态。",
  "Share the public request with the Egress administrator for approval.":"将公开登记请求交给 Egress 管理员审批。",
  "Set up an Ingress identity and restart first.":"请先设置 Ingress 身份并重启。",
  "Invalid connection card":"连接卡无效",
  "Verify the ID, fingerprint and addresses independently. Existing selectors may match this Egress. Add it?":"请独立核验 ID、指纹和地址。已有选择器可能匹配此 Egress。确认添加？",
  "Saved. Check the reload result and restart Ingress if required.":"已保存，请检查重载结果，按需重启 Ingress。",
  "Search rules":"搜索规则","No matching rules":"没有匹配的规则","Advanced settings":"高级设置","Drag to reorder":"拖动排序",
  "Destination networks":"目标网段","Exact match":"精确匹配","In network":"属于网段","In set":"属于集合"," or ":" 或 "," and ":" 且 ",
  "+ Add condition":"＋ 添加条件","Match every condition. Within a condition, match any value. Press Enter or paste multiple lines.":"同时满足以下全部条件，每个条件内匹配任一值。按回车添加，支持多行粘贴。",
  "Add condition":"添加条件","Remove":"移除","New Egress rule":"新建 Egress 规则","Edit Egress rule":"编辑 Egress 规则","New proxy rule":"新建代理规则","Edit proxy rule":"编辑代理规则",
  "Use an Egress name from this namespace. Transit paths are selected automatically.":"请选择当前命名空间中的 Egress。系统会自动选择中转路径。",
  "Match Egress resources by labels, tags or capabilities. Use Enter to add tags and one line per label.":"按标签、标记或能力匹配 Egress。按回车添加标记，标签每行一项。",
  "Stop Egress evaluation and continue with ordinary proxy rules.":"停止匹配 Egress 规则，继续匹配普通代理规则。",
  "Use a unique proxy tag to restrict this route to a single node. Use Enter to add tags and one line per label.":"使用唯一的代理标记可指定单个节点。按回车添加标记，标签每行一项。",
  "Choose among eligible proxies. Optional required properties restrict the pool.":"从可用代理中选择。可设置额外属性来缩小范围。",
  "Connect directly to the destination.":"直接连接到目标。",
  "Discard this rule edit?":"放弃本次规则编辑？","A rule name is required.":"请填写规则名称。","An Egress name is required.":"请填写 Egress 名称。",
  "Use one unique label key=value per line.":"每行填写一个 key=value，键名不能重复。","Use target ports from 1 to 65535.":"目标端口必须是 1 到 65535 之间的整数。",
  "Use a unique order across all Egress and proxy rules.":"顺序号不能与其他 Egress 或代理规则重复。",
  "Add a condition or choose Match all traffic.":"请填写至少一个条件，或勾选“匹配所有流量”。","Provide at least one selector property.":"请填写至少一个选择器属性。",
  "Runtime status":"运行状态","Console sections":"控制台导航","Runtime counters":"运行计数器","Pending":"待处理","Completed":"已完成","Cleanup pending":"清理中",
  "Search devices":"搜索设备","Authorization state":"授权状态","Advertised endpoints, one per line":"客户端可达的端点，每行一个","Choose addresses reachable from the device. Verify the Egress fingerprint independently before use.":"使用设备可访问的地址，连接前请独立核验 Egress 指纹。","Egress connection QR code":"Egress 连接二维码",
  "Named Egress":"指定 Egress","Egress selector":"Egress 选择器","Continue to ordinary proxies":"继续匹配普通代理","Any eligible proxy":"任意可用代理","Proxy selector":"代理选择器","Direct":"直连",
  "Exact hosts or IP addresses":"精确主机名或 IP 地址","Target ports":"目标端口","Protocols":"协议","Source networks":"源网络","Flow tags":"流量标记","Authentication identities":"认证身份","Process executables":"进程程序","GeoSite sets":"GeoSite 集合","GeoIP sets":"GeoIP 集合","Capabilities":"能力",
  "No Egress rules":"暂无 Egress 规则","No ordinary proxy rules":"暂无普通代理规则","All traffic":"全部流量","Move up":"上移","Move down":"下移",
  "Rules loaded.":"规则已加载。","Valid draft. No changes saved.":"校验通过，尚未保存。","Loading rules…":"正在加载规则…","Saving…":"正在保存…","Validating…":"正在校验…","Rules persisted. Check reload diagnostics for the active state.":"规则已保存，请查看重载诊断确认生效情况。","Validate this draft or save to apply changes.":"可校验草稿或保存以应用更改。","Discard unsaved rule changes and reload from the service?":"确定丢弃未保存的更改并从服务重新加载规则？",
  "Enable spec.web.editRules with tokenFile, restart Ingress and use rules:write on a supported source to edit.":"编辑时需配置 tokenFile 和 spec.web.editRules，重启 Ingress 并在受支持的配置源上使用 rules:write 权限。",
  "The service changed. Copy your draft before reloading.":"服务配置已更新，请先复制草稿再重新加载。","Separate documents with ---. Conversion to visual mode validates the draft. Saving can normalize formatting and remove comments.":"使用 --- 分隔多个文档。切换为可视化模式会校验草稿。保存可能规范化格式并删除注释。",
  "Suspend access and close all active Sessions.":"暂停访问并关闭所有活跃会话。","Permanently revoke access and close all active Sessions.":"永久撤销访问并关闭所有活跃会话。","Permanently remove this revoked record.":"永久删除此已撤销记录。","Allow new authenticated connections.":"允许建立新的认证连接。","Retire the current fingerprint and close its Sessions.":"撤回当前指纹并关闭对应会话。","Retire the staged fingerprint and close its Sessions.":"取消预置指纹并关闭对应会话。",
  "Waiting for confirmed cleanup before deletion.":"完成清理后才可删除。","Cleanup":"清理","Rotation":"轮换","Requires bearer-authenticated Web Gateway.":"需要启用令牌认证的 Web Gateway。","Invalid response":"响应无效","Incomplete inventory":"列表不完整","Access changed":"访问凭据已改变",

  "Online":"在线","Offline":"离线","Menu":"菜单","Control":"控制面","Runtime":"运行状态","Remote paths":"远端路径","Refresh":"刷新","Access":"身份验证",
  "Console access":"控制台身份验证","Bearer token":"访问令牌","Apply":"应用","Cancel":"取消","Close":"关闭","Save":"保存",
  "Stored for this tab only. Submit an empty token to clear access.":"令牌仅保存在当前标签页，提交空令牌即可清除。",
  "Overview":"概览","Rules":"规则","Nodes":"节点","Sessions":"会话","Paths":"路径","Connections":"连接","Listeners":"监听器","Subscriptions":"订阅","System proxy":"系统代理","Devices":"设备",
  "Streams":"数据流","Available paths":"可用路径","Target connections":"目标连接","Ready paths":"就绪路径","Usable paths":"可用路径",
  "Configuration generation":"配置代次","Observation generation":"观测代次","Authorization generation":"授权代次",
  "Capacity and admission":"容量与准入","Wire rate":"线路速率","Peak":"峰值","Admission":"准入状态","Allowed":"允许","Denied":"拒绝","Effective capacity":"有效容量","Observed":"观测时间","Last refresh":"上次刷新","Waiting for comparable observations":"等待可比较的观测数据",
  "Recent events":"近期事件","Type":"类型","Resource":"资源","Generation":"代次","Waiting for runtime snapshot":"等待运行时快照",
  "Loading…":"加载中…","No recent events":"暂无事件","Retry":"重试","Stale":"数据已过期","Unknown":"未知","Not ready":"未就绪","Ready":"就绪",
  "Access denied. Check the token and permissions.":"访问被拒绝，请检查令牌和权限。","Current state unavailable":"无法获取当前状态","Service reports stale data":"服务报告数据已过期","Live events":"实时更新中","Discovery failed":"获取服务能力失败","Status access unavailable":"无权查看状态","Live updates interrupted":"实时更新中断","Live updates interrupted. Reconnecting…":"实时更新中断，正在重连…","Older gateway. Status only. Upgrade to manage resources.":"旧版网关仅支持查看状态，请升级后管理资源。",
  "Changing credentials will discard the rule draft. Continue?":"更换凭据将丢弃规则草稿，是否继续？",
  "Delete this subscription and remove its managed nodes?":"确定删除此订阅及其管理的节点？",
  "Transport quality by Session":"各会话的传输质量","Authenticated sessions":"已认证的会话","Path":"路径","Session":"会话","Node":"节点","Listener":"监听器","Loss (ppm)":"丢包 (ppm)","Rate (bit/s)":"速率 (bit/s)",
  "State":"状态","Labels":"标签","Tags":"标记","State / reason":"状态与原因","Connection":"连接","Session / Stream":"会话 / 数据流","Target":"目标","Traffic":"流量","Kind":"类型","Bind":"监听地址","Sources":"来源","Subscription":"订阅","Source":"来源","Revision":"修订号","Last error":"最近错误",
  "Administrative metadata and current generation":"管理元数据与当前代次","Live local and target connection state":"本地与目标的实时连接状态","Configured ingress endpoints":"已配置的 Ingress 端点","Dynamic Transit Proxy sources":"动态中转代理来源","Operating system proxy settings":"操作系统代理设置","Owner scope":"生效账户范围","Platform effect":"平台效果","Restoration":"恢复状态","Use the address under Listeners for manual setup. Only the local owner can restore proxy settings.":"请使用监听器页面中的地址手动配置代理。只有本地所有者可以恢复代理设置。",
  "Enabled":"已启用","Disabled":"已停用","Unverified":"未验证","Manual":"手动配置","Enable":"启用","Disable":"停用","Revoke":"撤销","Delete":"删除","Edit":"编辑","Details":"详情","New subscription":"新建订阅",
  "No nodes":"暂无节点","No listeners":"暂无监听器","No subscriptions":"暂无订阅","No active sessions":"暂无活跃会话","No live connections":"暂无活动连接","No resources":"暂无资源","None":"无",
  "Connection card":"连接卡","Add device":"添加设备","No matching devices.":"没有匹配的设备。","Device details":"设备详情","All authorizations":"全部授权","Pairing invitations":"配对邀请","Issue invitations from the Egress CLI. Review the device ID and fingerprint independently before approval.":"在 Egress 命令行签发邀请，批准前请独立核对设备 ID 和指纹。",
  "Device fingerprint":"设备指纹","Request file or QR image":"请求文件或二维码图片","Or enter the device ID and fingerprint below.":"也可以在下方输入设备 ID 和指纹。","I independently verified the ID and full fingerprint.":"我已独立核验 ID 和完整指纹。","No invitations.":"暂无邀请。","Approve":"批准","Reject":"拒绝","Authorization":"授权","Activity":"活动","Current":"当前","Staged":"待提升","Stage key":"预置密钥","Stage replacement":"预置新密钥","Enroll":"登记","Promote":"提升","Cancel rotation":"取消轮换","Generate card":"生成连接卡","Save JSON file":"保存 JSON 文件",
  "Routing rules":"路由规则","Proxy rule runtime selection":"代理规则运行时选择","Temporary overrides affect new flows matched to an ordinary Proxy rule. Service restart restores automatic selection.":"临时覆盖只影响匹配普通代理规则的新流。服务重启后恢复自动选择。","No ordinary proxy rule runtime state":"暂无普通代理规则运行时状态","Pinned":"已固定","Restore automatic":"恢复自动选择","Pin":"固定","Proxy rule pinned":"代理规则已固定","Proxy rule restored to automatic selection":"代理规则已恢复自动选择","Ingress evaluates Egress rules first, then ordinary proxies, then the fallback.":"Ingress 依次评估 Egress 规则、普通代理规则和兜底策略。","Reload":"重新加载","Validate":"校验","Save rules":"保存规则","Visual":"可视化","Not loaded":"尚未加载","Saved":"已保存","Read only":"只读","Unsaved changes":"未保存的更改","Egress rules":"Egress 规则","+ Egress rule":"+ Egress 规则","Ordinary proxy rules":"普通代理规则","+ Proxy rule":"+ 代理规则","Fallback":"兜底策略","When no rule selects a route":"无规则匹配时","Reject connection":"拒绝连接","Connect directly":"直接连接",
  "Edit rule":"编辑规则","Name":"名称","Namespace":"命名空间","Order":"顺序","Destination":"目标","Action":"操作","Egress name":"Egress 名称","Require additional proxy properties":"要求额外代理属性","Match traffic":"流量匹配","Match all traffic":"匹配所有流量","All populated conditions must match. Enter alternatives on separate lines.":"所有已填写的条件均需匹配。每个备选值单独一行。","More conditions":"更多条件","Apply to draft":"应用到草稿","Edit node metadata":"编辑节点元数据","Set labels":"设置标签","Remove labels":"移除标签","Add tags":"添加标记","Remove tags":"移除标记","Display name":"显示名称","Source type":"来源类型","Source URL":"来源地址","Credentials reference":"凭据引用","Create":"创建","Automatic":"自动","Refresh interval (seconds)":"刷新间隔（秒）","Refresh timeout (seconds)":"刷新超时（秒）","Refresh attempts":"刷新尝试次数","Retry backoff (seconds)":"重试间隔（秒）","Cache path":"缓存路径","Cache max age (seconds)":"最大缓存时间（秒）",
  running:"运行中",connected:"已连接",fresh:"最新",idle:"空闲",stale:"已过期",unknown:"未知",degraded:"降级",disabled:"已停用",enabled:"已启用",revoked:"已撤销"
};
const chinese = (localStorage.getItem("language") || navigator.language).toLowerCase().startsWith("zh");
function t(value) {
  return chinese && Object.hasOwn(zh,value) ? zh[value] : value;
}

function localize() {
  document.documentElement.lang = chinese ? "zh-CN" : "en";
  if (chinese) {
    const walker = document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
      const node = walker.currentNode;
      const key = node.nodeValue.trim();
      if (key && t(key) !== key) node.nodeValue = node.nodeValue.replace(key,t(key));
    }
    for (const el of document.querySelectorAll("[aria-label]")) el.setAttribute("aria-label",t(el.getAttribute("aria-label")));
  }
  $("language").textContent = chinese ? "English" : "简体中文";
  $("language").onclick = () => {
    localStorage.setItem("language", chinese ? "en" : "zh-CN");
    location.reload();
  };
  function theme(dark) {
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    $("theme").textContent = dark ? (chinese ? "浅色" : "Light") : (chinese ? "深色" : "Dark");
  }
  theme((localStorage.getItem("theme") || (matchMedia("(prefers-color-scheme:dark)").matches ? "dark" : "light")) === "dark");
  $("theme").onclick = () => {
    theme(document.documentElement.dataset.theme !== "dark");
    localStorage.setItem("theme",document.documentElement.dataset.theme);
  };
}
