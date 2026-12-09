# 语义分析设计

本文说明 bscript 语义分析阶段应覆盖的检查点、类型系统契约与实施顺序。
语法与语法树约定见 [parser-grammar.md](parser-grammar.md)，目录职责见
[项目结构](project-layout.md)。

当前状态：全部规划项已实现，代码在 `src/sema.c`
（上下文与诊断）、`src/sema_check.c`（AST 遍历检查），公共接口为
`include/bscript/sema.h`。测试见 `tests/unit/test_sema.c`。

已确定并落地的两项决策：

1. 语义分析产物使用独立数据结构，AST 保持只读，不写回 `node->annot`。
2. map 必须显式全局声明，不再通过首次赋值隐式创建。

字段类型推导已接入：

- `args->field` 经 `kernel_types.tracepoint_field` 读取 tracefs format。
- kprobe `ptr->field` 经 `kernel_types.struct_field` 读取 vmlinux BTF。
- provider 通过 `sema_set_kernel_types()` 注入，测试使用表驱动 mock，
  生产使用 `kernel_types_system()`；tracefs 解析与 BTF 读取分属两个
  编译单元，测试无需链接内核读取代码。
- 字段解析结果带 `offset/size/is_signed`，供后续 IR 使用。

`out()` 记录布局与资源约束也已实现：

- 每个合法的 `out()`/`printf()` 调用生成一条 `sema_record`，字段按参数
  顺序记录偏移、8 字节对齐后的存储尺寸与转换符，供后端打包 perf event
  与用户态解码；`sema_find_record()` 按调用节点查询。
- 单 probe eBPF 栈预算 512 字节（局部变量加记录，保守估计）。
- 字符串字面量上限 512 字节，map value 上限 512 字节，array map 要求
  int key。

至此本文档的规划项已全部实现，语义分析阶段完成。下一阶段是 IR 与
代码生成。

## 目标与边界

语义分析位于语法树（AST）与中间表示（IR）之间，职责是：

- 拒绝语法合法但没有意义的脚本，并给出可定位的诊断。
- 为每个表达式确定类型，为每个符号确定定义与作用域。
- 从内核环境（tracefs format、BTF）推导语境相关的类型。
- 计算与类型直接相关的尺寸信息，供后续阶段使用。

语义分析不负责：

- 寄存器分配、栈槽地址、eBPF 指令选择。
- map 文件描述符分配、perf event 接线。
- 隐藏的语法改写或符号隐式改名。

类型归属、字节尺寸、存储位置三者必须分开。旧的 `annot_t` 把
`type/ksize/size/offs/loc/addr/mapid` 混在一起，导致语义分析被迫同时决定布局。
新设计中语义分析只确定类型与尺寸语义，`addr/loc/mapid` 留给后端。

### 产物：独立的语义上下文

语义分析不修改 AST，而是输出 `sema_ctx`（`include/bscript/sema.h`），
由后续 IR 阶段消费：

```
sema_ctx
├── types      : sema_type_entry[]     node_t* → sema_type
├── global     : sema_scope            全局 map 符号
├── scopes     : sema_scope*[]         每个 probe 一个，父作用域为 global
│   └── sema_symbol { name, kind, type, map, pos, used }
├── maps       : sema_map*[]           声明顺序的全局 map 表
│   └── sema_map { name, kind, key, value, pos, used }
├── records    : sema_record[]         out() 调用的记录布局
├── diags      : sema_diag[]           { severity, category, pos, message }
└── error_count                        含错误时停止编译
```

约定：

- `types` 以 AST 节点指针为键，语义分析结束后 AST 仍可被原样释放。
- `maps` 只来自显式声明，顺序遍历即可确定 map 数量与属性。
- `error_count > 0` 时编译流程在语义分析后停止，不进入 IR。
- `sema_type` 包含类型类别与语义尺寸，不包含栈地址或寄存器。
- 类型的 `pointee` 由持有方释放；`sema_record_type()` 接管传入类型的
  所有权，符号自身的类型通过 `sema_type_copy()` 复制入表。
- `probes` 表（traceid、format 字段缓存）待后端需要时补充。
- `kernel_types` 为可注入的内核类型提供者，见 `include/bscript/kernel_types.h`。

## 一、类型系统契约

类型系统是正交、可组合的最小集合，不再是 `NODE_*` 枚举的镜像。

| 类别 | 取值 | 说明 |
| --- | --- | --- |
| 标量 | `INT`（内部统一 s64） | `pid()`、整数字面量、算术与比较结果 |
| 字节序列 | `STR(size)` | 定长、NUL 结尾；`comm()`、`args->filename`、字符串字面量 |
| 聚合 | `REC(size)` | `out()` 打包的多字段记录 |
| 指针 | `PTR(BtfType)` | `(sk_buff*) arg0` 产生的内核地址，只能经 BTF 解引用 |
| map | `MAP(ktype, vtype, map_kind)` | 带 key/value 类型与 `HASH/ARRAY/PERF_ARRAY` 分类 |
| 特殊 | `VOID`、`ERROR` | 语句与 `out()` 等无值内置；`ERROR` 用于报错后继续分析 |

### 尺寸的两种含义

必须区分并分别记录：

- 语义尺寸：`strlen + 1`、`comm()` 的 16 字节。
- 存储尺寸：按 `_ALIGNED()` 对齐后的槽位大小。

混用两者会让 `out()` 的记录偏移算错。

## 二、检查点

### 1. 符号与作用域

- `:=` 引入新名字，左侧只能是标识符；同一作用域重复定义报错。
- `=` 只能赋给已定义名字，否则报“未定义”；map 下标用 `=` 写入，用 `:=` 报错。
- 局部变量与 map 分属两个命名空间：map 只在全局声明，局部变量只在
  probe 内声明。裸写 map 名（不带 `[...]`）报错。
- 作用域按 probe 隔离，`BEGIN`/`END` 各自独立。
- 局部变量不能遮蔽全局 map 名，声明时同名报错。
- 拒绝使用前引用：`x := x + 1` 中右侧 `x` 未定义。
- 提供“定义后未使用”警告，便于排错。

### 2. 内置函数签名表

用声明式表替代硬编码分支：

```
{ 名字, 参数个数, 参数类型, 返回类型, 允许的 probe 类别 }
```

覆盖 `pid/uid/gid/tid/cpu/ns/comm/strcmp/out` 等。语义分析查表即可，
新增内置函数不需要修改分析器控制流。

### 3. `out()` / `printf()` 格式串校验

这是示例脚本中最高频的错误来源，必须静态检查：

- 第一个参数必须是字符串字面量，否则无法静态校验。
- 转换符个数 == 实参个数。
- `%s` 只接受 `STR`；`%d/%x/%c` 只接受 `INT`。
  例如 `out("%s", args->ret)` 中 `ret` 是 `INT`，应报错。
- 宽度、精度、左对齐等修饰符合法；`%%` 不计数；不支持的转换符
  （如 `%n`）明确拒绝。
- 同时产出记录布局：每个参数的槽位尺寸与偏移，供 perf event 打包使用。

### 4. 运算符类型规则

- `+ - * / % << >> & | ^`：只允许 `INT`；字面量除数或模数为 0 直接报错。
- `== != < <= > >=`：两侧类型一致；`STR` 只允许 `==/!=`，
  大小比较提示使用 `strcmp()`。
- 字符串禁止算术；指针不允许算术（若允许加常量偏移需单独规定）。
- 比较结果类型为 `INT`（0/1）。
- 当前语法没有 `&& || !`，不要隐式支持。

### 5. `args->field`：tracepoint 语境类型推导

- `args` 是保留名，只在 `probe` 中合法；在 `kprobe`/`BEGIN` 中使用报错。
- 从 `events/<类别>/<事件>/format` 读取字段，得到偏移、尺寸、符号与 C 类型。
- 字段不存在时报错，并列出可用字段。
- 推导规则：`const char *` → `STR`，整型 → `INT`。
- 数组、位域、嵌套结构要么实现要么明确报“不支持”，不得默认当 `INT`。
- 该检查依赖运行环境，已通过 `kernel_types` 注入点隔离，测试用模拟数据。

### 6. `(type*) argN` 与 BTF 结构体字段（kprobe）

- 只允许出现在声明右侧（语法已限制）。
- `type` 必须能在 vmlinux BTF 中找到且为结构体。
- `argN` 的 N 必须在该函数参数个数内，并符合目标架构寄存器约定。
- `sk->len` 左侧必须是已 cast 的指针变量；用 BTF 计算字段偏移与类型，
  字段不存在时报错。
- 区分两类字段访问：
  - tracepoint `args->x`：从 raw 样本读取。
  - kprobe `ptr->x`：经 `probe_read_kernel` 解引用。
  两者类型来源不同，不共用假设。

### 7. map 显式声明与 key/value 一致性

map 必须在顶层显式声明，声明位于所有 probe 之外，脚本内全局可见。
首次赋值不再创建 map。

声明语法（需要 parser 扩展，见“对前端的要求”）：

```
map enter: str[int];              // hash：key 为 int，value 为 str
map curfreq: int[int];            // 同上，默认就是 hash
map lat: int[int] @array;         // 数组映射，key 必须是 int
map cnt: int[int] @percpu_hash;   // 每个 CPU 一个 value 槽
map bins: int[int] @percpu_array; // 两者组合；key 必须是 int
```

四种 kind 对应四种内核 map 类型：`HASH`、`ARRAY`、`PERCPU_HASH`、
`PERCPU_ARRAY`。

per-CPU 的 value 是「每 CPU 一份」，因此：

- 用户态读取时内核返回 `possible_cpus` 份槽，须按 CPU 求和后再显示；
- value 只能是 `int`：字符串需要挑某个 CPU 的副本，语义不成立，声明时报错；
- 聚合方法（`count()`/`hist()`）自动把 map 变成 per-CPU。内核里的累加是
  「读-改-写」，非 per-CPU 时两个 CPU 会互相覆盖；per-CPU 后每个 CPU 只写
  自己的槽，不需要原子指令。

规则：

- 未声明的 map 名在任何位置使用都报错，并提示补充声明。
- 重复声明同名 map 报错。
- 声明时确定 `key_type`、`value_type`、`map_kind`，写入 `sema_ctx.maps`。
- `m[k]` 的 `k` 必须与 `key_type` 一致；读取与写入都检查。
- `m[k] = v` 的 `v` 必须与 `value_type` 一致；对 map 用 `:=` 会报错，因为 map
  的名字在顶层声明里已经引入。
- 只声明未使用的 map 给警告，不分配内核资源。
- key 个数与尺寸映射到 eBPF `key_size`；value 尺寸取对齐后值。
- `array`/`percpu_array` 的 key 固定 4 字节（内核要求 u32），`hist()` 的 key
  固定 8 字节（桶号）。
- `max_entries` 采用默认值，可在声明中加可选参数，首版固定即可。

方法规则：

- `m[k].count()` 等价于 `m[k] = m[k] + 1` 的累加语义，要求 `value_type`
  为 `int`，否则报错提示改用显式赋值。
- 方法白名单：`count/hist`，后续可扩展 `sum/avg/min/max/clear`；
  未知方法名报错；`hist` 要求 key 为 `int`。
- `BEGIN`/`END` 中 dump 的 map 必须已声明。

迁移影响：`examples/` 中依赖隐式声明的脚本需要补声明，例如
`open_exit.bs` 顶部加 `map enter: str[int];`，
`cpu.bs` 加 `map curfreq: int[int];`（示例已完成迁移）。

### 8. 语句位置与上下文合法性

- `out()` 参数中不允许嵌套有副作用的调用。
- map 方法调用必须作为独立语句。
- 声明与赋值左侧只能是变量或 map 元素。
- `unroll N` 的 N 必须是编译期常量且不超过 eBPF 上限（512）。
- `if` 条件必须是 `INT`。
- `for` 的计数循环规则（实现见 `analyze_for()`）：
  - 只支持区间写法 `for (i : a..b)`。`for (kv : map)` 需要
    `bpf_for_each_map_elem` 和带 BTF func_info 的回调，即第二个 BPF 函数；
    后端每个 probe 只发一个函数，因此这一写法在语义期就报「不支持」，而不是
    留给校验器在加载期失败。
  - 区间两端必须是 `INT`；`end` 是开区间，`0..3` 依次取 0、1、2，与
    bpftrace 一致。
  - 循环变量按 `:=` 的规则绑定到当前 probe 作用域。作用域是平的，一个名字
    只对应一个栈槽，因此循环结束后变量仍然可见，两个循环也可以复用同名变量。
  - 同名变量已存在时必须是 `INT`；循环变量不能是已声明的 map 名。
  - 嵌套循环里不能重复使用外层循环变量；嵌套上限 4 层，因为校验器要为每层
    展开一遍状态。
  - 常量区间超过 4096 次给警告：校验器按迭代展开循环状态，迭代太多会撞上
    复杂度预算。这只是警告，能否通过仍由加载期决定。
- `BEGIN`/`END` 最多各一个，且不允许读 `args`、不允许 kprobe cast。
- 多个 probe 指向同一事件时，明确是合并还是报错。

### 9. 常量与资源约束

- 字符串字面量最大尺寸（旧实现为 64）；`comm()` 固定 16。
- map value 尺寸上限。
- 单 probe 栈预算 512 字节，可在语义期按最大活跃值预估并提前报错。
- 常量折叠可放在本阶段或 IR，但除零、unroll 次数、格式串必须在语义期确定。

### 10. 诊断质量

- AST 需要补 `{line, col}` 或 token 序号到行列的映射，否则无法定位。
- 一次报告多个错误，用 `ERROR` 类型抑制连锁报错，而不是 `fatal()` 直接退出。
- 返回结构化错误列表给 `main`。
- 错误分三类并使用不同文案：
  - 脚本错误：类型不匹配、未定义符号。
  - 环境错误：tracepoint 不存在、BTF 缺失。
  - 不支持：语法合法但后端尚未实现。

## 三、实施顺序

1. 类型与符号表骨架、诊断机制：`type_t` 重做、作用域、`ERROR` 传播、行列信息。【已完成】
2. 表达式与内置函数：签名表、算术与比较规则、声明与赋值。【已完成】
3. map 与方法：显式声明语法、声明表、key/value 一致性、方法表。【已完成】
4. 语境类型：`args->field`（可注入 format 源）、kprobe cast 与 BTF。【已完成】
5. `out()` 格式串与记录布局。【已完成】
6. 资源与常量约束：unroll、字符串上限、栈预算。【已完成】

每一步配套单元测试。符号与类型为纯逻辑可直接测；tracefs 与 BTF 部分
使用模拟数据源，避免依赖运行机器的内核。

## 四、对前端的要求

两项决策都需要 parser/AST 配合，语义分析开始前应完成：

1. **map 声明语法**：顶层项 `map IDENT : IDENT [ IDENT ] ("@" IDENT)? ;`，
   新增 `NODE_MAP_DECL` 节点承载名字、map 类别、key/value 类型名。
   类型名首版只需 `int` 与 `str`，`str` 可带可选尺寸。
2. **类型名到类型的映射**：由语义分析完成，parser 只保留标识符原文，
   不提前决定尺寸。
3. **位置信息**：token 记录行列，AST 节点保存起始位置，供诊断使用。
4. **AST 只读**：语义分析不得写 `node->annot`；`annot_t` 的去留与
   `event_buffer.c` 的用户态解码一起在后端重设计时处理。

## 五、待决策事项

1. `str` 类型的默认尺寸：固定 64，还是声明时必填，例如 `str<64>`。
2. 同一事件挂多个 probe 时是合并为一个 eBPF 程序还是分别加载。
3. map 声明是否需要可选 `max_entries` 与 `flags` 参数。
