# VisitWitness 上门陪伴凭证取证台

社区陪伴服务的质量核查员可以用本项目复核合成的上门到访记录。派出工作台、随行终端和见证端共同写入一次试验。即使终端各自报告了到访、确认和离开，发生时刻也可能已超出派出工作台给出的授权。报告保留判断依据、原始二进制日志、制品身份、每条证据的发生时间及接收顺序。

所有标识和时刻都来自项目内的合成台架。台架只运行项目自带的 ELF 程序。判读规则用于台架试验。

## 使用环境

Linux x86-64，Node.js 22.23.4，npm 10.9.9，GCC 12.2.0，GNU Binutils 2.40。项目采用 Node.js 内置库。下面三项可以在离线环境完成。

```sh
npm run build
npm test
npm run acceptance
```

构建时核对被测 ELF 的 GNU build ID 和取证符号。采集时临时编译制品，让工作台及其子进程向 FD 3 写出二进制记录。各进程结束后清理临时文件。案卷目录应位于支持硬链接的本机文件系统，不要通过外部程序同时改动已收录文件。

## 现场案卷

```sh
node bin/visit.js collect --cabinet work --id morning --situation routine
node bin/visit.js review --cabinet work --id morning
node bin/visit.js tape --cabinet work --id morning --visit 41
node bin/visit.js frame --cabinet work --id morning --number 2
```

工况包括正常到访（`routine`）、授权撤回（`revoked`）、未见确认（`unconfirmed`）、超时后到访（`late`）、两组到访交错（`parallel`）、共用值班终端一次见证归属存疑（`contested`）、后补现场辨识（`resolved`）和同时刻两次独立见证（`twin`）。`review` 复核案卷摘要并从原始记录重算。每组到访的结论分为 `confirmed`、`outside-authority`、`needs-evidence`。终端时间使用单轮合成时钟的毫秒刻度。授权从发放时刻起有效，到有效期届满、撤回、会合窗口届满或已结案的最早时刻失效，失效点本身不再有效。见证在到访后、离开前，最多晚于到访 150 毫秒。确认的接触时间至少为 60 毫秒。

## 共用值班终端的见证归属

两位陪伴者在相邻时间完成各自试次时，共用的值班终端可能只写出一次匿名现场见证（`sight` 帧，到访与凭号均为 0，附属值携带会合码）。在出现可区分的现场记录前，两组到访各自的授权、到访和离开事实仍可独立复核，但同一次见证不能给两组都办理完成：两组都停在 `needs-evidence`，并各自记下 `unattributed-shared-sighting`。仅当终端后补一条辨识记录（`bind` 帧，附属值给出对应会合码、凭号指向本组授权），且辨识发生在授权有效期内、见证落在本组接触窗口内时，拥有对应关系的那一组才转为 `confirmed`；另一组保留全部既有观察，带着 `sighting-attributed-elsewhere` 与自身授权继续单独待证。报告先到不参与归属判断。

相同时刻发生的两次独立见证由不同会合码区分，各自被 `bind` 辨识后分别确认，不会被合并成重复的一次。对同一会合码重复辨识、辨识无对应见证或辨识先于见证都会留在台账问题中而不会双重确认。`collect` 对三种共用终端工况可加 `--order swapped`，让第二组的终端记录先到达；业务判读只依据发生时钟、凭号和会合码，因此交换接收顺序得到相同结论，`compare` 仍为 `same-findings`，`reproduce` 按登记的顺序重放。

```sh
node bin/visit.js collect --cabinet work --id held --situation contested
node bin/visit.js collect --cabinet work --id held-swap --situation contested --order swapped
node bin/visit.js collect --cabinet work --id known --situation resolved
node bin/visit.js collect --cabinet work --id pair --situation twin
node bin/visit.js attribution --cabinet work --id known
node bin/visit.js compare --cabinet work --a held --b held-swap
```

`attribution` 从已归档原始字节重放归属台账：每条匿名见证的帧位置、候选到访、后补辨识帧、归属组与每组的待证原因，可追溯从待证到可归属的变化。`frame` 对 `sight`/`bind` 帧给出会合码、候选组和归属角色。

`tape` 显示接收顺序与推定的发生顺序，`frame` 解释一帧所用的派出依据，`sources` 分别显示三个来源。用 `timing` 查接收先后与发生时钟的差异。该命令统计一条记录到达时，已经收到的记录中有几条的发生时刻更晚。同一时刻不构成一次顺序倒置。`extract` 按连续帧范围给出精确字节副本及原始位置，片段保留源证据引用。

`compare --cabinet DIR --a ID --b ID` 比较同制品及判读规则下的证据变化和结论。`reproduce` 重跑已登记的工况并比较，接收顺序不同可以得出相同的业务结果。`list` 支持按 ID 分页，损坏文件继续可见。`qualify` 以给定案卷的制品和判读版本查看五类工况的台架覆盖，重复的同工况同字节证据合并计数。扫库上限或坏档会使覆盖结论待定。

资料文件保存完整字节和摘要。CRC32 与 SHA-256 用于检测证据损坏，目录仅面向授权本地使用者。程序以 JSON 输出结果，成功取到试次证据后可正常返回待证或超授权结论。退出码 64 表示参数问题，66 表示没有该记录，73 表示同编号已提交，1 表示采集或复核失败。

## 原生字节协议

每帧 32 字节。开头是 ASCII `VLOG`，后接版本、事件类型、来源和保留位四个字节。其余为小端无符号整数，依次是来源内发送序号、到访编号、派出凭号、相对发生时刻、按事件类型解释的附属值、前 28 字节的 CRC32。来源区分派出工作台、现场终端和见证端。每个来源的发送序号从 1 开始，独立于记录的发生时钟。字节完全相同的同序号重送只算一次；同序号不同内容、断号、尾帧不全或终止帧后还有字节都会使采集失败。

| 事件 | 取证来源 | 附属值 |
|---|---|---|
| open | 工作台 | 预计结案上限 |
| grant | 工作台 | 授权有效期上限 |
| revoke | 工作台 | 0 |
| arrive | 终端 | 0 |
| verify | 见证端 | 0 |
| depart | 终端 | 0 |
| close | 工作台 | 0 |
| sight | 见证端 | 会合码（到访/凭号为 0 的匿名见证） |
| bind | 终端 | 对应会合码（凭号指向本组授权） |
| end | 工作台 | 本轮声明的到访数 |

`sight` 与 `bind` 仅用于共用值班终端工况。`sight` 的到访编号和派出凭号必须为 0，附属值为正的会合码；`bind` 携带正常到访编号与凭号，附属值为它所辨识的会合码。

