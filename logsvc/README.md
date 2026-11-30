# logsvc — 日志追随服务与独立写日志进程

本机应用日志的持续 HTTP 读取系统，不依赖外部采集平台。由两个进程组成：

- **`writer.py`** — 独立写日志进程。向配置目录中的**一个固定文件名**追加
  UTF-8 行记录；轮转为 *rename 再新建*（不处理原地截断）；每代文件拥有
  不可复用的身份，并在关闭旧句柄后发布**关闭证明**。
- **`service.py`** — FastAPI + SQLite 主服务。追随目录中积存的各代文件，
  以真实流式 HTTP（NDJSON）向订阅者交付记录，提供确认、失效与状态接口，
  并按保留上限实际删除旧代文件。

两进程通过日志目录内的 `registry.sqlite`（写进程单方面发布）解耦；
主服务另有独立的服务库（游标、订阅者、记录索引）。

## 代次身份与关闭证明（核心设计）

- 每代文件的身份是注册表中的 `gen_id`（uuid4）+ 持久化单调计数器给出的
  `seq`；即使文件被删除，序号也绝不复用。
- 主服务**从不**把文件名、mtime 或碰巧相等的 inode 当作永久身份：
  - 开放代次：磁盘文件 inode 必须等于注册表登记的 inode，且不得缩小；
  - 关闭代次：必须匹配写进程发布的关闭证明（最终大小 + 全文 SHA-256）；
  - 每次主服务重启后所有代次一律重新核验（`verified` 归零重查），核验
    失败标记 `lost`，绝不把同名新文件的数据当作旧代交付。
- 轮转时写进程先 rename、关闭旧句柄、计算证明，再一次事务提交
  「旧代关闭 + 新代创建」。服务只有在核验关闭证明后，才把旧文件末尾
  未换行的残行作为**一条** `incomplete=true` 的记录交付。
- 开放代次在轮转提交前的短暂窗口内看起来像"被替换"，服务会容忍数个
  扫描周期才判定 lost（注册表行不变且连续失败 5 次）。

## 记录与交付语义

- 一条记录可分多次写入；只有含换行符的字节才作为完整记录交付。
- 交付次序：按代次 `seq`，再按代内字节位置；旧代交完才交新代。
- 每条交付记录携带来源字节区间 `{gen_id, seq, idx, start, end}` 便于核对，
  以及服务签发的 `cursor`（HMAC 签名，含订阅者与位置）。
- 已交付未确认的记录可重复（重连用旧游标即可重放），但不会丢失、也不会
  被同名新文件的数据替换（读取时按 gen 路径 + inode 再校验）。
- 每个订阅者独立确认进度；游标持久化，跨服务重启有效。

## HTTP 接口

| 方法/路径 | 说明 |
|---|---|
| `POST /sources/{s}/subscribers` | 新建订阅，`{"mode":"earliest"\|"tail"}`（从最早可用 / 当前末尾开始）→ `{sub_id, cursor}` |
| `GET /sources/{s}/stream?sub_id=&cursor=` | NDJSON 长连接流；不带 cursor 时从该订阅者已确认位置继续。心跳行为 `:hb` |
| `POST /subscribers/{id}/ack` | `{"cursor": "..."}` 确认进度（单调前进，幂等） |
| `POST /subscribers/{id}/invalidate` | 显式失效慢订阅者 |
| `GET /subscribers/{id}` | 订阅者状态 |
| `GET /status` | 代次（状态/大小/在读响应数）、订阅者、保留用量、证据用量 |
| `PUT /admin/retention` | `{"max_bytes": N\|null}` 设定最大保留总字节数 |
| `POST /admin/reclaim` | 立即执行一轮回收（扫描循环也会持续执行） |
| `POST /evidence` | 提交工单取证（见下） |
| `GET /evidence/{ticket}` | 工单状态与逐段清单 |
| `GET /evidence/{ticket}/download` | 下载已封存工单的 tar 包（清单 + 原始字节） |
| `DELETE /evidence/{ticket}` | 删除终态工单，释放证据配额（工单号永久作废） |
| `PUT /admin/evidence-quota` | `{"max_bytes": N\|null}` 设定证据字节配额 |

失效或进度丢失时返回 `410`，body 为
`{"detail":{"error":"progress_lost","earliest_available":{"seq":N,"gen_id":"..."}}}`，
绝不悄悄从新一代继续。

## 工单取证（evidence tickets）

调查人员为事故取证，提交工单号与一组按 **来源、代次（`gen_id`）、字节区间**
指定的证据：

```json
POST /evidence
{"ticket_no": "INC-42",
 "ranges": [{"source": "main", "gen_id": "…", "start": 0, "end": 18}]}
```

选段规则（任一不满足即**整单拒绝**，不留下任何部分工单）：

- 目标代次必须属于已知来源、**已关闭**、已通过写进程关闭证明（大小 + 全文
  SHA-256）核验，且已完整建立记录索引。
- 区间为左闭右开 `[start, end)`，且必须**恰好由完整的已索引记录组成**：
  起点与终点都落在记录边界上，覆盖的每条记录都完整包含。已确认封口的
  **无换行尾记录**也是一条合法记录。
- 同代次内重复、相交或相邻的区间合并为一段（只按合并后的字节数计费）。
- 目标代次已经进入回收（`deleting`/`deleted`/`lost`）→ `409`，整单失败。

接受后接口**立即返回**；后台线程把所选区间连同 `manifest.json`（每段的来源、
代次、seq、区间、SHA-256）封成不可变 tar 包。封存期间：

- 客户端按 `GET /evidence/{ticket_no}` 轮询状态（`pending`→`sealing`→`sealed`
  或 `failed`）；
- 所选代次被 `evidence_holds` **钉住**，回收不会删除它们；其它代次的日常
  回收与订阅确认照常进行；
- 服务重启后 `sealing` 归零为 `pending` 重新封存（半成品临时文件丢弃），
  已接受请求所选字节仍可继续使用；
- 若源文件在封存完成前丢失、被替换或关闭证明核验失败，工单转为 `failed`
  并释放其保留（之后即可回收），下载返回 `409`。

工单号在服务内唯一：

- 同号重发且**合并后选段等价** → 返回原工单（`200`），不重复计费；
- 同号但选段不同 → `409`；
- 已删除工单号永久作废，不能再用于封存。

只有 `sealed` 工单可下载；待封存、失败、已删除工单均不可下载。tar 包中
`manifest.json` 为逐段清单，`ranges/NNN-<gen>-<start>-<end>.bin` 为原始字节，
可按来源、代次、区间与 SHA-256 逐段核对。封存完成后原日志文件照常回收，
而工单下载的内容（清单与字节）在重启或原文件回收后保持一致——包已独立
于源文件。

证据配额（`PUT /admin/evidence-quota` 或 `--evidence-max-bytes`）按**每张工单
合并后的原始字节数**计费，`pending`/`sealing`/`sealed` 均计入，不同工单
分别计费；校验或配额拒绝不会留下部分工单，也不阻止任何源文件回收。
相同工单的重试不重复计入，并发申请在同一个 `BEGIN IMMEDIATE` 事务里
校验+预占，不会超额。封存与下载均以有界内存流式处理（`--evidence-chunk-bytes`
控制分块），证据体量可大于可用内存。

`DELETE /evidence/{ticket_no}` 仅对终态（`sealed`/`failed`）工单有效，用于
释放配额；删除会真正移除封存包，工单号保留为墓碑。

## 保留回收与失效

- 仅当代次**已关闭**（写进程已关闭句柄）、**所有仍有效的同来源订阅者都
  已确认越过它**、且**没有 HTTP 响应正在读它**时才可回收；回收真实
  `unlink` 文件（数据库保留审计行，状态 `deleted`），不是只隐藏记录。
- 写进程尚未关闭的文件（开放代次）即使超出保留上限也绝不删除。
- 删除决策先在事务中落库（`deleting`）再删文件；崩溃后重启会完成
  已批准的删除。
- 确认与失效都经 `BEGIN IMMEDIATE` 串行化：竞争有明确先后——失效先
  提交则后续确认返回 410；确认先提交则该进度被尊重。
- 慢订阅者只能被**显式**失效（接口或运维操作）；服务自身不做自动失效。

## 运行

```bash
pip install -r requirements.txt

# 写进程（stdin 命令驱动：write/writeline/writehex/rotate/sleep/quit）
python writer.py --dir /var/log/myapp --name app.log

# 主服务（--source 可重复；可选 :LOGNAME 钉扎固定文件名）
python service.py --source main=/var/log/myapp:app.log \
                  --db /var/lib/logsvc/svc.sqlite --port 8000 \
                  --evidence-dir /var/lib/logsvc/evidence \
                  --evidence-max-bytes 1073741824
```

证据相关参数：

- `--evidence-dir DIR` — 封存包目录（默认 `<db 所在目录>/evidence`）。
- `--evidence-max-bytes N` — 证据字节配额（默认不限），也可运行时用
  `PUT /admin/evidence-quota` 调整。
- `--evidence-chunk-bytes N` — 封存/校验流式分块大小（默认 1 MiB）。
- `--seal-ready-timeout S` — 重启后等待关闭证明重新核验的最长秒数
  （默认 30）。

## 测试

```bash
python -m pytest tests/ -q
```

集成测试以真实子进程运行写进程与 uvicorn 服务，覆盖：写半行后轮转、
连续多代轮转、慢消费者失效、响应途中断开重连、两个进程重启、容量回收
实际删除文件（且不删未关闭文件）、同名文件替换拒绝交付、多字节字符
跨多次写入拼合、tail/earliest 订阅语义。

`tests/test_evidence.py` 覆盖工单取证：选段为完整已索引记录（含封口无换行
尾记录）、重复/相交/相邻区间合并、整单拒绝与无残留、待封存/已封存分别
计费与配额、并发不超额、同号等价重发幂等与改选段冲突、删除释放配额且
工单号作废、待封存代次被回收钉住、重启续封（不重复计费）、源文件丢失
转 failed 并释放保留、下载字节与清单跨重启/回收一致、大证据小分块有界
内存封存与下载、以及订阅/确认行为不受影响。

## 明确不处理的情形

- 原地截断（truncate）：开放代次文件缩小即判 lost。
- 无关闭证明的关闭（写进程崩溃且文件被替换/删除）：判 lost。
- 回收不等待无效订阅者；其旧游标得到 410 与最早可用代次。
