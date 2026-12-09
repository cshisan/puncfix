# 微软拼音标点切换：定位与 Rust 修复方案

日期：2026-12-09。范围：本机 Windows 原生新微软拼音。仅排查和设计，未修改注册表、系统文件或进程内存。

后续选择：用户要求磁盘文件补丁、无后台程序、无自动重打补丁，并通过单个 EXE 界面部署/卸载。
当前实现见 `README.md`；下文内存补丁路线保留为最初分析，不是最终部署方式。

2026-12-09 实现更新：0.2 已改用匹配 PDB 与内置的 11 函数指令规则，定位结构兼容版本中的补丁位置；
不再以固定文件偏移作为新版本部署依据。后文的“未修改/未实现”描述是最初诊断时的历史状态。
用户此前已部署 0.1；本轮检查到磁盘 DLL 为补丁哈希，本轮没有再次修改系统 DLL。
0.2 对当前基线生成相同的两个补丁字节，仍未完成实际输入或重启后加载验证。

## 结论与证据范围

本机二进制中存在一条明确的覆盖路径：启用“中文输入时使用英文标点”后，拼音标点输出函数向下游传入强制英文标点参数，使下游跳过当前标点模式查询。这能够解释“Ctrl + . 切换后仍输出英文标点”的现象。

已完成本机配置、模块、微软公开 PDB 符号和反汇编核对。未进行现场按键复现、运行时状态跟踪或补丁验证，所以不能声称本次按键一定已经到达处理器，也不能声称候选补丁已经修复成功。

## 本机基线

| 项目 | 观测结果 |
| --- | --- |
| 系统 DisplayVersion | 26H2 |
| 系统 build + UBR | 26300.10248 |
| 架构 | AMD64 / x64 |
| 当前项目 | 排查前为空目录 |
| 配置路径 | HKCU\Software\Microsoft\InputMethod\Settings\CHS |
| UseEnglishPunctuationsInChineseInputMode | DWORD 1 |
| EnableChineseEnglishPunctuationSwitch | 此键下未显式设置；不能据此推断功能关闭 |
| 目标模块 | C:\Windows\System32\InputService.dll |
| 文件版本 | 10.0.26100.10248 |
| 文件长度 | 4,988,928 字节 |
| SHA-256 | 069ae926409dd45dc64e4cff591246fc09fa41f1689acb09d123792513d2a377 |
| 加载情况 | 在本次检查的 ctfmon.exe 中已加载 |

系统版本来自本机注册表；没有将它等同于所有 Windows 用户的“最新稳定版”。注册表 ProductName 仍为 Windows 10 Pro，不能单独用该字段判断 Windows 版本。

从微软符号服务器取得与 DLL CodeView 标识匹配的 InputService.pdb，存于 `%TEMP%\puncfix-diagnostics\InputService.pdb`。解析所得地址与符号索引在同目录 `symbols.tsv`。以下均为该 DLL 版本的 RVA，不是可跨版本复用的绝对地址。

## 调用路径

1. `ChxIME::VKeyHandlerHotkeyPinyin::RefreshHotKeySettings`，RVA `0x5E5AC`：
   读取设置 ID `0x23`，对应 `EnableChineseEnglishPunctuationSwitch`，保存快捷键启用状态。
2. `ChxIME::VKeyHandlerHotkeyPinyin::HandleStringKeyAsHotKey`，RVA `0xCA6A8`：
   存在对句点虚拟键 `0xBE` 和修饰键的检查；符合条件后发送 `ImeCommandID_TogglePunctuation`。
3. `ChxIME::InputMethodBase::ProcessCommandWorker`：
   标点命令分支位于 RVA `0x5B7DD`，以模式参数 `4` 调用 `ToggleConversionMode`，再进入 `ChangeConversionMode`。
4. `ChxIME::ProcessorContext::ToggleInputMode`，RVA `0x29A150`：
   模式参数为 `4` 时翻转标点状态；`IsChinesePunctuation` 和 `GetConversionMode` 使用该状态。
5. `ChxIME::CompositionEditorPinyin::OnFocusChanged` 和 `OnImeSwitching`：
   读取设置 ID `0x1A`，对应 `UseEnglishPunctuationsInChineseInputMode`，保存至相关接口对象的 `+0x79` 字段。
6. **覆盖点：**`ChxIME::CompositionEditorPinyin::InsertSymbol`，RVA `0x2BAAB0`：
   检查上述字段；字段为真时直接将第三参数设为 `true`，交给 `CompositionEditorBase::InsertSymbolWorker`。
7. 下游 `SymbolPicker::GetConversionModeCompliantSymbol`，RVA `0x2E4E40`：
   强制参数为真时跳过 `ProcessorContext::IsChinesePunctuation` 查询，选择英文标点路径。

输出逻辑可概括为以下解释性伪代码，变量名不是微软源码：

```text
force_english = configured_english_punctuation || existing_slash_exception
output = pick_symbol(current_punctuation_mode, force_english)
```

另一方面，`InputScopeMode::InitiateConversionMode` 在 RVA `0x192A8` 附近也读取设置 ID `0x1A`，用于初始化标点状态。因此，可保留默认状态初始化，单独移除每次输出时的配置覆盖。

## 候选最小补丁

目标行为：选项决定初始英文标点状态；随后 Ctrl + . 通过输入法现有状态切换中英文标点。

仅在 `CompositionEditorPinyin::InsertSymbol` 中取消“配置为真就强制英文”的跳转，继续执行原有斜杠特殊处理和原生模式判断。

该版本关键指令：

```asm
; RVA
2BAABA  cmp byte ptr [rcx + 79h], 0
2BAABE  lea rdi, [rcx - 178h]
2BAAC5  mov rbx, rdx
2BAAC8  jne 2BAAD8h        ; 配置为真，强制参数设为 true
2BAACA  call IsInsertingSlashSymbol
2BAACF  test al, al
2BAAD1  jne 2BAAD8h        ; 保留原有斜杠特殊处理
2BAAD3  xor r8b, r8b
2BAAD6  jmp 2BAADBh
2BAAD8  mov r8b, 1
```

候选修改：RVA `0x2BAAC8` 的 `75 0E` 改为 `90 90`。这是静态分析得到的候选位置，不是已经通过运行验证的发布补丁。

预期效果：初始化仍使用现有设置；每次输出不再无条件服从该设置，而是使用当前模式。斜杠例外、全半角、候选提交、错误处理和后续通知逻辑不变。

## Rust 实现路线

推荐首先实现严格限定版本的运行时补丁工具。Rust 负责进程、模块和版本识别，以及补丁安装、检查、撤销；实际变化发生在原生输入法模块的代码中。

1. **只读检查阶段**：核对架构、文件版本、完整哈希、目标 RVA 和周围指令；检查目标进程实际加载的模块。遇到未知版本或其他补丁直接拒绝修改。
2. **单次安装阶段**：选定当前用户会话中的实际输入法宿主，通过 Windows API 在受控安全停点修改目标模块的两个字节；恢复页保护并刷新指令缓存，回读验证。需要处理并发执行和失败回滚，不能假定两个字节写入天然安全。
3. **撤销阶段**：仅在内存内容与本工具安装的补丁一致时恢复原始字节。重复安装、重复撤销应有明确结果。
4. **验证后再决定常驻**：初版只处理一次安装/撤销。进程重启会丢失内存补丁；如确实需要长期使用，再加入对目标宿主重启的处理，每次重新验证版本和指令。

不需要新建输入法、字符替换引擎或键盘事件拦截器。现有快捷键处理、模式状态和标点转换函数继续承担这些工作。

直接修改磁盘上的系统 DLL 属于另一种部署方式，会涉及文件保护、原有签名有效性和 Windows 更新覆盖问题。此阶段不采用它。

## 必须完成的运行验证

- 未打补丁基线：中文输入、选项开启；记录快捷键入口、切换前后标点状态及实际输出，确认没有额外的快捷键拦截问题。
- 打补丁后：初始英文标点；第一次 Ctrl + . 切中文；第二次切回英文；重复切换正常。
- 选项关闭时，原有标点切换行为正常。
- 检查逗号、句号、问号、引号、括号和斜杠；覆盖有/无未提交拼音、英文输入模式及全半角状态。
- 检查切换输入框、应用和输入法后的状态；尊重现有应用与输入范围的初始化规则。
- 至少在普通桌面文本框和浏览器文本框验证；检查实际使用的其他输入宿主是否需要独立处理。
- 验证撤销、宿主重启、版本不匹配、目标字节不匹配时的行为。

## 范围和风险

当前仅创建本报告，并将公开符号及索引保存到临时目录。未写 Rust 修复程序，未注入代码，未改注册表、系统文件或任何进程内存。

候选修改依赖特定版本的二进制布局，Windows 更新后必须重新定位。输入法宿主中错误的内存修改可能中断输入，因此必须先完成单机运行验证，再考虑长期部署。此方案的静态证据充分，但真实按键到输出的完整运行闭环尚未验证。
