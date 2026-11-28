# 管理入口试改台（本地 HTTP 网关）

值班员远程改网关时，最怕的是管理入口断线后改不回来。这个项目提供一个本地
Flask 网关 + 网页控制台：先在**限时试改**里把管理入口临时指向新目标，只有经
本次试改路径探测成功，才能在限时内确认并落库；超时、取消或进程重启都会自动
恢复上次已确认的目标。

业务入口（`/app`）另外支持“内网分批换签”：面板可保存一份 PEM 根包，根包里
可以同时放旧 CA 和新 CA 的证书。`/app` 转发 HTTPS 上游时用**系统根 + 该根包**
校验证书链与主机名，因此换签期间新旧实例都能访问；校验失败返回 502。管理入口
流量和试改探测只用系统根，不读取这份根包。

## 快速开始

```bash
docker compose up --build -d
# 打开 http://localhost:8000
```

首次启动会在 SQLite 中写入默认目标。数据保存在命名卷 `gateway-data` 的
`/data/gateway.db` 中，重建容器不会丢失已确认配置。

预置的转发目标：

| 预置 | 容器地址 | 行为 |
| --- | --- | --- |
| 正常（HTTP） | `http://mock-normal:8080` | 立即返回 200 |
| 慢响应（HTTP） | `http://mock-slow:8080` | 约 5 秒后返回 |
| 不可达（HTTP） | `http://mock-unreachable:8080` | 该端口无监听，连接被拒绝 |
| 旧 CA 签发的 HTTPS | `https://mock-tls-old:8443` | 证书由 `certs/old-ca.pem` 签发 |
| 新 CA 签发的 HTTPS | `https://mock-tls-new:8443` | 证书由 `certs/new-ca.pem` 签发 |

两个 HTTPS 上游的证书 SAN 同时包含 `mock-tls-old`、`mock-tls-new`，所以能否
访问只取决于根包里的 CA，而不是主机名。默认业务目标是旧 CA 的实例，但首次启动
**私有根为空**，因此 `/app` 会先返回 502——这正是“还没加根包”的表现。打开网页
“业务入口”试发会看到 `TLS 证书链/主机名校验失败`；把 `certs/old-ca.pem` 的内容
粘进根包并保存后，试发与 `/app` 立刻变成 200。把新旧 CA 拼在一起
（`certs/old-new-ca.pem`，或不含密钥的 `old-ca.pem` + `new-ca.pem`）即可同时
访问两边。`certs/mismatch-server.pem` 是给自测用的主机名不匹配证书。

在网页“发起试改”里点预置按钮即可填入地址。确认时限默认 60 秒，可通过
`DEADLINE_MIN_SECONDS` / `DEADLINE_MAX_SECONDS` 调整范围。

## 网页与接口

打开 `/` 是控制台，包含：

- 当前“已保存”和“实际生效”的管理入口目标，以及业务入口目标；
- 发起试改（目标 + 确认时限，同一时间只允许一笔试改）；
- 进行中试改的倒计时、探测框和“确认并保存 / 取消试改”；
- 业务入口目标 + PEM 根包（可同时放新旧 CA，可清空私有根），以及“试发”；
- 最近的配置审计记录。

网关转发路径：

| 路径 | 用途 |
| --- | --- |
| `/mgmt/...` | 管理入口流量。试改期间临时指向候选目标，确认前不落库 |
| `/app/...` | 业务入口流量，使用已保存的业务目标 + PEM 根包 |
| `/mgmt-trial/<试改编号>/probe?path=/x` | 唯一计入确认的探测路径，绑定当前试改并转发到候选目标 |

JSON 接口（控制台使用，也可用 curl）：

```bash
curl -s localhost:8000/api/status
curl -s -X POST localhost:8000/api/trials -H 'Content-Type: application/json' \
  -d '{"target":"http://mock-normal:8080","deadline_seconds":60}'
curl -s 'localhost:8000/mgmt-trial/<id>/probe?path=/health'
curl -s -X POST localhost:8000/api/trials/<id>/confirm
curl -s -X POST localhost:8000/api/trials/<id>/cancel
# 目标 + 根包一起保存（roots 为空字符串表示清空私有根）
curl -s -X POST localhost:8000/api/config/business -H 'Content-Type: application/json' \
  -d '{"target":"https://mock-tls-new:8443","roots":"<PEM 文本>"}'
# 只改目标：不带 roots 字段，已保存的根包保留
curl -s -X POST localhost:8000/api/config/business -H 'Content-Type: application/json' \
  -d '{"target":"https://mock-tls-old:8443"}'
# 按已保存的目标 + 根包发一笔 GET，只看结果不改配置
curl -s 'localhost:8000/api/business/probe?path=/health'
curl -s 'localhost:8000/api/history?limit=20'
```

## 业务根包与换签规则（代码中的实现位置）

| 规则 | 实现 |
| --- | --- |
| 根包可同时放新旧 CA | `gateway/trust.py` 逐块解析 PEM，保留全部 CA；`old-ca.pem` + `new-ca.pem` 可直接拼接 |
| 可清空私有根 | 传 `roots: ""`；保存后为空，`/app` 只用系统根 |
| `/app` 用系统根 + 根包校验链和主机名 | `business_ssl_context()` 基于 `ssl.create_default_context()`（系统根、`check_hostname=True`）再 `load_verify_locations`；`forwarding.request_upstream` 用该 context |
| 校验失败返回 502 | TLS 校验错误标记 `error_kind="tls_verify"`，`/app` 返回 502 和 `upstream_tls_error` |
| 管理入口和试改探测只用系统根 | `management_proxy` 与 `TrialManager.probe` 固定传 `system_ssl_context()`，从不读 `business_roots` |
| 目标与根包一起保存 | `/api/config/business` 带 `roots` 时，两个键在同一个 SQLite 事务里写入（`ConfigStore.set_many`） |
| 旧接口只改目标时保留根包 | 不带 `roots` 字段走 `set_business_target`，只写 `business_target` |
| 每笔 `/app` 请求取同一份快照 | `TrialManager.business_route()` 用一条 `SELECT ... WHERE key IN (...)` 读取两个键 |
| 在途请求沿用原配置，保存不等它们 | 请求只在开头读一次快照；保存事务不获取请求级锁 |
| 根包无效/保存失败两项都保留原值 | 根包在写库前校验（`normalize_root_bundle`），失败返回 400；写库异常整笔回滚 |
| 重启加载最后保存的一对 | 两个键都存在 SQLite；`seed_defaults` 只在缺失时写入，不覆盖已有值 |
| 存储的根包损坏时失败关闭 | 保存时已校验；若库被手工改坏，`/app` 返回 502 `invalid_stored_roots`，不回退到“仅系统根” |

根包校验是严格的：只接受 `CERTIFICATE` 块，块外只允许空行和 `#` 注释，Base64
严格解码，DER 必须能解析且保留为 CA 信任锚（叶子证书会被拒绝）。重复证书会
去重；保存后统一为规范化 PEM。`/api/status` 只返回每个 CA 的主题和 SHA-256
指纹，便于核对换了哪几个根，不返回私钥（根包本来也不应含私钥）。

## 安全规则（代码中的实现位置）

| 规则 | 实现 |
| --- | --- |
| 同一时间只开一笔试改 | `TrialManager._trial` 单槽位 + 状态锁；第二笔返回 409 |
| 确认前候选目标不落库 | 候选只存在进程内存的 `Trial` 中；SQLite 只写确认值 |
| 只有本次试改路径的探测成功才能确认 | `/mgmt-trial/<id>/probe` 绑定当前试改编号；探测结果必须 `ok`、属于同一试改、且在时限内完成（`TrialManager.probe`） |
| 确认须在限时内 | `TrialManager.confirm` 用单调时钟校验 `expires_mono` |
| 超时回退 | 每次读取路由/状态时 `_expire_locked` 丢弃过期试改；管理入口回到已保存值 |
| 重启回退 | 试改状态只在内存；启动时 `ConfigStore.discard_open_trial` 清掉上次未确认的标记并记审计 |
| 晚到的探测不能用于下一笔 | 探测结果带发起时的试改编号，完成时编号或时限不匹配即丢弃（`counts_for_confirmation=False`） |
| 试改期间可改业务入口 | 业务目标与根包直接写 SQLite，独立于管理试改快照 |
| 管理回退保留业务改动 | 回退/超时/确认都只操作 `management_target` 键 |

另外：

- 单进程约束：试改状态在进程内存中，因此同一数据库只允许一个网关进程。
  `gateway/instance_lock.py` 用 `flock` 拒绝第二个进程；Dockerfile 固定
  `--workers 1`。
- 目标地址校验：只允许 `http`/`https`，拒绝带用户名密码、片段和空白的目标；
  探测路径只能是相对路径，防止绕过候选目标。
- 探测与转发都不自动跟随上游 3xx，真实应答（含 4xx/5xx）原样返回；只有 2xx/3xx
  才算探测成功。
- 每次试改开始、探测、确认、超时、取消、重启丢弃都会写审计记录。

## 本地开发与自测

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q                       # 66 个自测
python wsgi.py                  # 开发时直接跑（默认 :8000，数据库 /data）
```

自测使用真实的 Flask 应用、真实 SQLite 文件，以及真实的本地 HTTP/HTTPS 上游，
没有 mock 转发路径或证书校验：`tests/test_trust.py` 用 `certs/` 里的旧 CA、新
CA、主机名不匹配证书起三个真实 TLS 上游，覆盖旧/新/双 CA、仅系统根、清空根包、
主机名不匹配、根包无效与保存失败回滚、管理入口/试改探测隔离、在途请求快照、
并发读写的成对一致性、进程重启恢复。`tests/test_gateway.py` 覆盖原有的试改安全
规则。

与实际 Docker 演示等价的本地复现（无需 Docker）：

```bash
# 两个真实 TLS 上游（旧/新 CA），一个慢响应上游
TLS_CERT=certs/old-server.pem TLS_KEY=certs/old-server.key \
  MOCK_MODE=mock-tls-old PORT=18443 python mocks/app.py &
TLS_CERT=certs/new-server.pem TLS_KEY=certs/new-server.key \
  MOCK_MODE=mock-tls-new PORT=18444 python mocks/app.py &
GATEWAY_DB=/tmp/gw.db DEFAULT_BUSINESS_TARGET=https://localhost:18443 \
  python wsgi.py &
# 打开 http://localhost:8000 ，在“业务入口”粘贴 certs/old-new-ca.pem 后保存并试发
```

## 配置项

| 环境变量 | 默认 | 说明 |
| --- | --- | --- |
| `GATEWAY_DB` | `/data/gateway.db` | SQLite 路径 |
| `DEFAULT_MANAGEMENT_TARGET` | `http://mock-normal:8080` | 首次启动的默认管理目标 |
| `DEFAULT_BUSINESS_TARGET` | `http://mock-normal:8080`（compose 中为 `https://mock-tls-old:8443`） | 首次启动的默认业务目标 |
| `PRESET_TARGETS` | 三个预置 | JSON 数组，覆盖网页预置按钮 |
| `DEADLINE_MIN_SECONDS` | `5` | 确认时限下限 |
| `DEADLINE_MAX_SECONDS` | `300` | 确认时限上限 |
| `PROBE_TIMEOUT_SECONDS` | `10` | 单次探测/业务试发超时 |
| `FORWARD_TIMEOUT_SECONDS` | `20` | 转发请求超时 |

## 目录

```
gateway/
  app.py             Flask 路由、网页、转发、业务试发
  trial.py           单笔试改状态机（确认/回退/晚到隔离）
  config_store.py    SQLite 配置与审计
  forwarding.py      HTTP 转发与探测（可注入 TLS context）
  trust.py           PEM 根包校验、系统根/业务 TLS context
  validation.py      输入校验
  instance_lock.py   单进程锁
  templates/panel.html, static/
mocks/app.py         预置正常/慢/不可达上游，可选 TLS
certs/               演示用旧/新 CA 与服务器证书（仅演示，含私钥勿用于生产）
tests/               自测
docker-compose.yml   gateway + HTTP 预置上游 + 旧/新 CA 的 HTTPS 上游
```

## 实现要点、实测与余项

### 实现

1. **根包存储**：新增配置键 `business_roots`，与 `business_target` 同表。首次启动
   播种为空字符串（仅系统根）。`seed_defaults` 不覆盖已有值。
2. **严格校验**（`gateway/trust.py`）：逐块提取 `CERTIFICATE`，块外只允许空行/
   `#` 注释；严格 Base64；DER 用 `SSLContext.load_verify_locations` + 
   `get_ca_certs(binary_form=True)` 验证其确实成为信任锚（叶子证书会被静默丢弃，
   因而被拒绝）；去重并规范化 PEM。全空/纯空白视为“清空私有根”；只有注释视为
   错误（避免误清）。
3. **两种 TLS context**：`system_ssl_context()` 给管理入口与试改探测；
   `business_ssl_context(roots_pem)` = 系统默认 context（`check_hostname=True`，
   `CERT_REQUIRED`）再加根包。两者都按内容缓存，避免每次请求重复解析。
4. **转发**：`request_upstream` 新增 `ssl_context` 参数；证书/主机名错误标记为
   `tls_verify`，其他 TLS 错误 `tls_handshake`，连接错误 `network`。`/app` 对前
   两种返回 502 `upstream_tls_error`，并区分于 `upstream_unreachable`。
5. **原子读写**：`ConfigStore.get_many` 用一条 `SELECT ... IN (...)` 取同一快照；
   `set_business_config` 先校验根包，再用 `set_many` 单事务写两个键，异常整笔回滚。
   `/api/config/business` 带 `roots` 即一起保存；不带即走旧路径只改目标。
6. **试发**：`GET /api/business/probe?path=` 按与 `/app` 相同的快照和 context 发一笔
   GET，只观察不修改。网页“试发”按钮展示状态、延迟、根数、失败类别与响应预览。
7. **失败关闭**：若库里的根包被手工改坏，`/app` 返回 502 `invalid_stored_roots`，
   不会悄悄退化成“仅系统根”。

### 实测（本机，Python 3.11 + 真实 TLS 上游，非 Docker）

| 场景 | 结果 |
| --- | --- |
| `pytest -q` | **66 passed**（原有 37 + 新增 29） |
| 仅系统根访问旧 CA 实例 | 502 `upstream_tls_error` / `error_kind=tls_verify` |
| 根包=旧 CA 访问旧实例 | 200，`mock=mock-tls-old` |
| 根包=旧 CA 访问新实例 | 502（`unable to get local issuer certificate`） |
| 根包=旧+新 CA 访问新实例 | 200，`mock=mock-tls-new` |
| 根包=旧+新 CA 访问旧实例 | 200，`mock=mock-tls-old`（同一根包可跨换签） |
| 只改目标（旧接口，不带 roots） | 根包保留，`roots_updated=false`，`/app` 用新目标+旧根包成功 |
| 清空根包（`roots: ""`） | 保存后 0 个私有根，旧实例立刻 502 |
| 根包含叶子证书 / 垃圾文本 / 截断 | 400 `invalid_roots`，目标与根包均未变，`/app` 仍按旧对工作 |
| 写库异常（monkeypatch 抛错） | 两项均保留原值 |
| 管理探测 + 业务根包已设 | 探测仍 `ok=false, error_kind=tls_verify`，不能确认 |
| `/mgmt` 转发 + 业务根包已设 | 502 TLS 校验失败（管理只用系统根） |
| 慢上游在途 3s 时保存新目标+新根包 | 保存在 ~0.01s 内返回；在途请求仍以旧对完成（3.01s），下一请求用新对 |
| 并发读 `get_many` 与 40 次写入交错 | 只观察到 (旧目标,旧根包) 或 (新目标,新根包)，无混搭 |
| 进程重启 | `/api/status` 与 `/app` 均加载最后保存的一对 |
| 主机名不匹配（旧 CA 签发、SAN=wrong.example） | 502，`error_kind=tls_verify`（`mismatch`） |
| `certs/old-new-ca.pem` 直接粘贴保存 | 规范化后 2 个 CA，去重与 CRLF 处理正常 |

### 余项 / 限制

- **本环境没有 Docker**，`docker compose up --build` 未在本机运行；compose 与
  Dockerfile 只做了结构校验。请在有 Docker 的机器上执行一次，并确认
  `mock-tls-old`/`mock-tls-new` 两个服务起在 8443。
- 演示证书（含私钥）随镜像打包，**仅用于本地演示**；生产请通过面板粘贴自建 CA，
  不要把私钥放进根包或镜像。
- 根包只校验“能否作为信任锚”，不做有效期、用途（如 `CA:TRUE` 之外的 pathlen）、
  吊销（CRL/OCSP）检查；这些交由上游证书链本身与系统策略。若需要强制 CRL/OCSP，
  需再实现。
- 每次保存的根包全文会进入审计表 `config_history.new_value`（便于追溯），如果
  根包很大或含敏感元数据，需要按合规要求清理审计表。
- 根包上线后若要回滚，重填旧内容并保存即可；当前不做“多版本根包”历史回放。
- 其余原有余项（单进程、无认证、不改写 `Location`、无 WebSocket）不变。
