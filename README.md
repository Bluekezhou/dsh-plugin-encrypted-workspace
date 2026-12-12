# DSH 加密工作区（Linux）

### 进程限制：只有已登记的进程树能读取明文

普通挂载（Web 面板和 `mount` 命令）使用插件自带的 `bin/gocryptfs-gate`：在 gocryptfs v2.7.0 上加了一层按调用进程放行的检查，补丁见 [gate/](gate/)。FUSE 每次请求都带调用方的线程号，gate 换算成进程后沿父进程链向上查找：

- 调用方是已登记进程本身或其后代，就放行；否则返回 `EACCES`，包括列目录、读、写、`cd`，以及经 `/proc/<pid>/cwd` 绕路访问。挂载根目录的 `stat` 和 `df` 仍对所有进程开放，`mountpoint`、卸载因此照常可用。
- 进程身份按 PID 加启动时间记录，PID 被复用不会继承授权；已登记进程退出后，它的授权及其后代的资格一并失效。
- 被确认过的后代会被记住，之后即使被 `setsid`、`nohup` 或父进程退出甩到 init 下，仍保留访问权。**从未在脱离前访问过卷**的守护进程会被拒绝。
- 内核的目录项和属性缓存关闭，避免其他进程从缓存里看到文件名。

**登记方式：** Web 面板挂载时自动登记当前 DSH Host 进程，DSH 的所有会话（文件工具和 Bash 子进程）都能访问；DSH 重启后旧 Host 的登记随之失效，面板显示「授权当前 DSH」，输入卷密码重新登记（加密会话在此期间的表现见下文「重启 DSH 后」）。终端用法见下文 `allow`、`revoke`、`grants`。登记新进程必须提供卷密码，由 gate 自己校验；撤销和查询只校验对方是同一用户（`SO_PEERCRED`）。每个挂载点有自己的 0600 控制套接字，位于 `/run/user/<uid>/workspace-vault/`。

**边界：** 能 ptrace 已登记进程的同用户程序可以借它的身份读取（本机 `kernel.yama.ptrace_scope=0` 时任何同用户进程都可以；设为 2 可收紧）。root 不受限制。

**构建：** 需要 Go、git 和网络，在插件目录运行 `gate/build.sh`。所有 Go 缓存和自动下载的工具链放在 `/var/tmp/dsh-plugin-encrypted-workspace-go`。没有 `bin/gocryptfs-gate` 时普通挂载会拒绝执行，不会退回不受限的 gocryptfs。真实挂载验收脚本：`gate/probe.sh bin/gocryptfs-gate`。

### 在 Web 页面操作（无需终端）

打开 **设置 → 加密工作区**。日常挂载面板管理当前 DSH Host 用户的 `~/dsh-vault`：第一次创建卷并确认口令，有卷则直接解锁。解锁后只有当前 DSH 进程及其子进程能读取 `work`，在新会话的工作目录选择器里选择面板显示的 `work` 绝对路径。结束后离开该工作目录、关闭占用它的程序，再回到面板卸载。面板不会强制卸载或删除文件，也不会把当前会话自动切换到其他目录。操作口令只在专用密码框输入，不要粘贴到聊天里。

密码框支持 HTTPS、同机 localhost 和指定的 VPN 入口 `http://172.21.80.197:7891`。其他远程 HTTP 地址不接收密码。VPN 入口用随客户端打包的 node-forge 1.4.4 完成 RSA-OAEP/SHA-256，加密随机数来自浏览器；插件不会自行判定 VPN 是否连接。Web 管理器挂载到正在运行的 DSH Host 所在的命名空间，属于普通挂载；它不会把现有 Web 服务切换到私有模式。仅挂载在 `work` 内的文件受卷加密保护，不会加密已有项目或聊天记录。

**从 Web 转换为私有卷：** 当 `~/dsh-vault/work` 是符合安全检查的非空普通目录，且 `~/dsh-vault-private` 不存在时，面板提供转换操作。先停止写入源目录，再在面板设置新卷密码并确认。转换复制并校验数据，保留原明文；不会切换当前会话，也不会自动启动私有 DSH。完成后可用下面的 `private` 命令打开新卷。失败后不要删除源文件；已存在的目标不会被覆盖。

### 重启 DSH 后：加密会话留在工作区

DSH 重启后新 Host 进程没有授权，卷内文件不可读，这是按 PID 登记的既定行为；需要重新输入一次卷密码。启用了会话路由（`session-routing.patch.yml`）时，在此期间：

- 卷已挂载但未授权时，卷内会话仍然列在工作区里（标题来自明文投影缓存），点开会提示「加密会话存储已锁定，请到设置授权」。路由层用 `~/.dsh/encrypted-workspace/vault-index.json` 提供这些会话的头信息：只有会话 id、cwd 和创建时间（id 本来就在明文的 `workspace.json` 里），不含标题和事件；卷可读时自动刷新，权限 0600。
- 同一个 Host 的索引实例按顺序处理卷内会话列表读取、增量更新和写盘，避免慢查询覆盖后创建的会话。索引写入失败会告警，不影响已经写入卷内的会话；内存保留最新快照，在下次刷新、创建加密会话或 `flush` 时重试（即使内容相同），原子替换成功才清除待写标记。没有后台重试定时器，也不提供跨进程写锁；若进程在重试前退出，需等卷可读后重新列出会话来刷新索引。
- DSH 工作区注册表只在会话目录「不存在」时保留归属，目录「无权限」会在工作区下一次写入（例如新建会话）时把会话永久剪成未分组。会话服务在 `workspaceRegistry` 就绪后，按索引里已验证过的 cwd 为这些会话担保成员身份，授权后无需重启即可继续对话。注册表内部结构变化时插件只记录警告，不再担保。
- 面板「授权当前 DSH」或 Web 挂载成功后，未被任何工作区记账的卷内会话自动归回 cwd 对应的工作区，按创建时间排位；目录已经没有工作区的保持未分组，与 DSH 移除项目的语义一致。
- 卷被卸载（而非仅未授权）时这些会话再次隐藏，归属仍保留。未授权期间会话搜索不可用，因为搜索索引要读取每个列出的会话。

### 可选：用终端管理其他卷或启动私有 DSH

以下命令应在宿主机自己的交互终端执行。

```bash
VAULT="$HOME/ai/dsh-plugins/dsh-plugin-encrypted-workspace/bin/workspace-vault"
BASE="$HOME/dsh-vault-demo"   # 选一个新目录，勿与原项目重叠
mkdir -m 700 -- "$BASE" && mkdir -m 700 -- "$BASE/cipher" "$BASE/work"
"$VAULT" init "$BASE/cipher"
```

`cipher` 是持久保存、备份的密文目录（备份应包含配置和隐藏文件）；`work` 是查看明文的空挂载点。不要把密文目录当工作区，不要覆盖现有目录。两种用法二选一：

### 只允许已登记的进程树访问

```bash
"$VAULT" mount "$BASE/cipher" "$BASE/work"            # 登记当前 shell 及其子进程
"$VAULT" mount --allow 12345 "$BASE/cipher" "$BASE/work"  # 或改为登记指定 PID（可重复）
(cd "$BASE/work" && dsh tui)                          # 当前 shell 的子进程可以访问
"$VAULT" allow "$BASE/work" 23456                     # 追加登记一个已在运行的进程（如编辑器），需输入卷密码
"$VAULT" grants "$BASE/work"                          # 列出已登记进程
"$VAULT" revoke "$BASE/work" 23456                    # 撤销；它的子进程同时失去访问权
"$VAULT" unmount "$BASE/cipher" "$BASE/work"
```

省略 `allow` 的 PID 时登记调用它的 shell。

### 从普通目录转换为私有加密工作区

先关闭会修改源目录的程序。在宿主机交互终端运行（需 `rsync` 和下述私有模式依赖）：

```bash
VAULT="$HOME/ai/dsh-plugins/dsh-plugin-encrypted-workspace/bin/workspace-vault"
BASE="$HOME/dsh-vault-private"  # 必须尚不存在，不能位于源目录内
"$VAULT" convert "$HOME/dsh-vault/work" "$BASE" &&
  "$VAULT" private "$BASE/cipher" "$BASE/work"
```

`convert` 在独立挂载命名空间创建新卷，按终端提示设置并再次输入卷密码，复制包括隐藏文件在内的内容，校验后卸载。它不会覆盖现有卷、移动或删除源目录；原件仍是明文。符号链接原样保留，不会把链接指向的外部文件加密。源目录不能是挂载点、包含子挂载或特殊设备等文件。失败时可能留下不完整的新卷，排查后请选择新的目标路径重试。以后直接运行第二行命令中的 `private` 子命令打开新卷，无需重复转换。

### 仅向新启动的 DSH 进程树提供正常路径视图

```bash
"$VAULT" private "$BASE/cipher" "$BASE/work"
```

私有挂载必须在启动 DSH **之前**建立。已经运行的 Web 服务不会因此获得访问权。在新 DSH 中建立测试文件时，宿主的另一个终端应仍然看到空的 `work`。如果私有命名空间或挂载失败，不要在裸挂载目录继续工作，也不要把公共挂载当作私有模式使用。

私有模式仍使用原版 gocryptfs，靠挂载命名空间隔离，不做 PID 检查。

**隔离边界：** 私有模式隔离的是挂载表，不是针对宿主 root 或同 UID 恶意程序的强制访问控制；例如有权限的进程仍可能通过 `/proc` 访问明文。若其他本机进程不可信，请使用独立系统账户或虚拟机。两个模式均不保护已经发送给模型的数据、DSH 的会话记录、日志、工具缓存、编辑器备份或被子进程复制到工作区外的文件。不要在两个位置同时挂载同一密文目录。

### 在真实主机上验收

需要 Linux、Python 3、可访问的 `/dev/fuse`、gocryptfs、fusermount3（或 fusermount）和 util-linux；私有模式还需允许创建挂载和 PID 命名空间，非 root 用户还需用户命名空间。默认启动 `dsh tui`；如需其他 profile，在 `private` 参数后附 `--` 及 DSH 参数。插件按 profile 安装，当前 Web profile 中可让助手调用 `encrypted_workspace_status` 查询当前会话目录位于哪种挂载；该工具不能解锁，也不会推断整盘是否加密。

自动测试：在插件目录运行 `python3 -m unittest discover -s tests -v`，无 FUSE 设备时跳过真实挂载往返测试；Node 测试运行 `node --test 'tests/*.test.mjs'`（需要 `DSH_INSTALL_DIR`），其中含针对真实 `dsh-workspace` 注册表的回归测试：卷不可读时会话不被隐藏、也不会被剪成未分组。手动验收请使用一次性的新卷：

1. 普通挂载后，在 `work` 写入一个测试文件；第二个终端读取应返回 `Permission denied`，在第二个终端执行 `allow` 后可以读取。卸载后 `work` 应为空，重新挂载后文件内容应保持不变。
2. 卸载普通挂载，再执行 `private`。新 DSH 中应能读取测试文件并通过子进程修改；在外部终端执行 `mountpoint "$BASE/work"` 应返回非零，且不能在这个路径看到测试文件。
3. 退出新 DSH，再次私有打开，确认修改仍在。输错口令必须失败，不能启动到一个未加密的空工作区。

设计参考本机的 [pi-secure 启动器](../../pi-toolkit/src/secure/bin/pi-secure) 和 [私有命名空间验收](../../pi-toolkit/tests/conformance/secure-private-ns.test.ts)。
