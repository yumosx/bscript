# IR 与 eBPF 后端设计

本文定义语义分析之后的编译阶段：中间表示（IR）、寄存器与栈分配、eBPF
特色数据结构的落地方式。前置契约见
[semantic-analysis.md](semantic-analysis.md)，指令宏见
`include/bscript/insn.h`。

当前状态：设计方案，尚未实现。

## 一、设计约束与取舍

### 目标平台的硬约束

| 约束 | 数值 | 对方案的影响 |
| --- | --- | --- |
| 通用寄存器 | R0–R9，其中 R10 为只读帧指针 | 可分配的只有 R6–R9 四个被调用者保存寄存器 |
| 参数寄存器 | R1–R5，调用后全部失效 | helper 调用前必须腾空 |
| 返回值 | R0，调用后失效 | 不能跨调用保存值 |
| 栈 | 512 字节，按 R10 负偏移寻址 | 所有聚合值与溢出槽位必须精打细算 |
| 控制流 | 只允许有界循环（校验器能证明终止） | 只有 `for` 的回边是后向跳转，IR 仍不需要通用 CFG 与 SSA |
| 指令数 | 特权加载方最多 100 万条（未特权方 4096 条） | 程序缓冲区按需扩容，`ebpf_emit` 在上限处停止；跳转偏移仍是 `int16`，所以单个跳转的距离有界 |
| 校验器 | 要求内存访问有界、类型可证 | 指针运算与长度必须常量可推 |

### 核心取舍：不做通用优化 IR

旧 IR（`ir_t/bb_t/reg_t`，带基本块、活跃区间、虚拟寄存器）对一个
“每个 probe 只有几十条指令、无循环、四个可用寄存器”的目标来说是过度
设计，也是它错乱的根本原因。

新方案采用**三地址码线性序列 + 少量基本块标签**，寄存器分配用
**线性扫描 + 固定调用约定**，不做 SSA、不做图着色、不做全局活跃分析。

理由：

1. `for` 的回边会把「循环携带」的值带过一遍循环体，这些值一律钉在栈槽里，
   其余值的活跃区间仍是程序点区间，线性扫描足够。
2. 四个可分配寄存器使得复杂分配算法的收益趋近于零。
3. 绝大多数值是“算一次用一次”的临时值，直接落到栈上反而更少指令。
4. 后端必须处理的是 eBPF 调用约定与校验器限制，而不是通用优化。

## 二、编译流水线

```
AST + sema_ctx
   │
   ├─ 1. lowering        带类型的 AST → 线性 IR（三地址码）
   │
   ├─ 2. frame layout    为变量、临时值、record 分配栈槽（先算栈，后算寄存器）
   │
   ├─ 3. regalloc        标量值的活跃区间 → R6–R9，放不下则溢出到槽位
   │
   ├─ 4. emission        IR → struct bpf_insn[]，回填跳转偏移
   │
   └─ 5. runtime build   创建 map、加载程序、attach、装配 perf event
```

每个阶段都是独立可测的纯函数，输入输出都是普通数据结构。

## 三、IR 定义

### 3.1 值与位置

IR 不引入虚拟寄存器编号，而是直接引用**值的位置**，位置在分配阶段被
逐步确定：

```c
typedef enum ir_loc_kind {
  IR_LOC_NONE,     /* 尚未分配 */
  IR_LOC_IMM,      /* 立即数，仅常量 */
  IR_LOC_REG,      /* 物理寄存器 R6–R9 */
  IR_LOC_STACK,    /* r10 + offset 的槽位 */
} ir_loc_kind;

typedef struct ir_value {
  sema_type type;        /* 借用语义分析结果 */
  ir_loc_kind loc_kind;
  int32_t imm;           /* IR_LOC_IMM */
  uint8_t reg;           /* IR_LOC_REG */
  int16_t offset;        /* IR_LOC_STACK，负值 */
  const node_t *origin;  /* 来源 AST 节点，诊断用 */
  int def_index;         /* 定义它的 IR 指令下标 */
  int last_use;          /* 最后一次使用的指令下标 */
} ir_value;
```

要点：

- `IR_LOC_IMM` 让常量直接进入指令，不占用寄存器也不占栈。
- `def_index/last_use` 在 lowering 时顺带计算，就是活跃区间。
- 字符串等聚合值只允许 `IR_LOC_STACK`，寄存器只承载 8 字节标量。

### 3.2 指令

```c
typedef enum ir_op {
  /* 数据移动 */
  IR_MOV,        /* dst = src                       */
  IR_LOAD_IMM,   /* dst = imm                       */
  IR_LOAD_CTX,   /* dst = *(ctx + offset)           */
  IR_STORE,      /* *(r10 + dst.offset) = src       */

  /* 算术与比较 */
  IR_ALU,        /* dst = lhs op rhs，op 为 BPF_ADD… */
  IR_CMP,        /* 产生 0/1，op 为 BPF_JEQ…        */

  /* 控制流 */
  IR_LABEL,      /* 基本块起点，仅用于回填          */
  IR_JMP,        /* 无条件跳到 label                */
  IR_JMP_FALSE,  /* cond == 0 时跳到 label          */
  IR_EXIT,       /* return 0                        */

  /* eBPF 特色 */
  IR_MAP_LOOKUP, /* dst = map_lookup(map, key)       */
  IR_MAP_UPDATE, /* map_update(map, key, value)      */
  IR_MAP_DELETE, /* map_delete(map, key)             */
  IR_HELPER,     /* 调用内核 helper，args 在 R1–R5   */
  IR_PROBE_READ, /* 从内核地址读 size 字节到栈槽     */
  IR_EMIT,       /* 把 record 槽位写入 ring buffer    */
} ir_op;

typedef struct ir_insn {
  ir_op op;
  ir_value *dst;
  ir_value *lhs;
  ir_value *rhs;
  int32_t imm;          /* 立即数、helper id、字段偏移 */
  uint32_t size;        /* 读写宽度 */
  int32_t label;        /* 跳转目标 */
  struct ir_map *map;   /* map 操作的目标 */
  source_pos_t pos;
} ir_insn;

typedef struct ir_block {
  int label;
  size_t first;        /* 在 insn 数组中的区间 */
  size_t last;
} ir_block;

typedef struct ir_program {
  const node_t *probe;
  ir_insn *insns;
  size_t count;
  ir_block *blocks;
  size_t block_count;
  ir_value **values;   /* 所有待分配的值 */
  size_t value_count;
  int16_t stack_used;  /* 分配阶段填充 */
} ir_program;
```

控制流只用 `IR_LABEL/IR_JMP/IR_JMP_FALSE` 三种：语法里的 `if/else` 与
`for`。`for` 是唯一的后向跳转，它是 lowering
产生的固定形状的计数循环，而不是任意 CFG。

### 3.3 lowering 规则

| AST | IR |
| --- | --- |
| 整数字面量 | `IR_LOAD_IMM`，位置为 `IR_LOC_IMM` |
| 字符串字面量 | 写入栈槽的常量拷贝，位置为 `IR_LOC_STACK` |
| `m[k]` 的 key/value | `needs_address`：无论常量还是临时值都强制分配栈槽，先 `IR_STORE`/`IR_STORE_IMM` 落写再调用 |
| `m[k].hist()` 的桶号 | 无分支的二分：每步按「是否 ≥ 2^s」把 0 或 s 移入，避免 6 个条件分支 |
| `a + b` | `IR_ALU`，左值若为 IMM 则折叠 |
| `a == b` | `IR_CMP`，结果 0/1；大小比较用有符号跳转（`JSGT/JSGE/JSLT/JSLE`），因为整数是 64 位有符号 |
| `args->f` | `IR_LOAD_CTX`，偏移取 `sema_type.offset` |
| `ptr->f` | `IR_PROBE_READ`，目标为栈槽 |
| `pid()` 等 | `IR_HELPER`，结果先落 R0 再保存 |
| `comm()` | `IR_HELPER get_current_comm`，目标栈槽 |
| `strcmp(a, b)` | `IR_STRCMP`：两串都在栈槽，发射时按字节展开，比较 `min(两串类型尺寸)` 个字节，与 bpftrace 的规则相同，不再额外封顶；停在首个不同字节或共同的 NUL，结果是该字节差（负数/0/正数）。每字节 4 条指令，展开后的程序由 `ebpf_emit` 扩容缓冲区承载 |
| `m[k]` 读 | key 写自己的槽 → `IR_MAP_LOOKUP`（空指针检查后拷贝，缺失键得 0） |
| `m[k] = v` | key 与 value 各写自己的槽 → `IR_MAP_UPDATE` |
| `m[k].count()` | lookup → 若空则初始化 → 加一 → update；map 是 per-CPU，各 CPU 只写自己的槽 |
| `m[k].hist()` | key 先取 log2 桶号（0 表示负数），其余同 `count()`；map 的核键固定 8 字节 |
| `out(...)` | 按 `sema_record` 逐字段写槽 → `IR_EMIT` |
| `if` | `IR_JMP_FALSE` + 标签 |
| `for (i : a..b)` | `i = a`；`Lcheck`：`IR_CMP i >= b` + `IR_JMP_FALSE Lend`；循环体；`i = i + 1` + `IR_JMP Lcheck`；`Lend:`。`b` 在循环外求值一次（非常量时拷进自己的槽） |
| `for` 的循环变量、循环体内读写的变量 | 置 `needs_address`，钉在栈槽：它们的活跃区间跨回边，线性扫描无法表达 |

`for` 的回边是后向跳转（`off < 0`），校验器靠循环变量与常量上界证明它
终止。上界来自 map 读取或 helper 返回值时校验器可能拒绝，这属于加载期
错误，不在 lowering 里判断。

## 四、栈帧布局

### 4.1 分区

栈帧自 R10 向下增长，按用途分区，避免不同生命周期的值互相挤占：

```
r10 - 0      ┌──────────────────────┐
             │ 保留区（helper 参数对齐）│  0 .. -15
r10 - 16     ├──────────────────────┤
             │ record 暂存区          │  out() 打包，一次只有一个活跃 record
r10 - A      ├──────────────────────┤
             │ 局部变量槽             │  按声明顺序
r10 - B      ├──────────────────────┤
             │ 临时值与溢出槽          │  表达式中间结果、寄存器溢出
r10 - 512    └──────────────────────┘
```

规则：

- 所有槽位 8 字节对齐，聚合值按 `_ALIGNED(size)` 占槽。
- **record 暂存区只分配一份**，尺寸取本 probe 最大 record；`out()` 之间
  复用，因为语义分析已证明 record 不跨语句存活。
- 临时槽采用**线性扫描复用**：`last_use` 最早的空闲槽优先，而不是每个
  临时值都新开槽。
- `stack_used` 超过 512 时后端报错；语义分析的预估值偏保守，实际值以
  这里为准。

### 4.2 变量槽位

- `INT`、`PTR` 变量：8 字节。
- `STR` 变量：`_ALIGNED(size)` 字节。
- cast 得到的指针变量：8 字节，内容是内核地址。
- 变量若被分配为 `IR_LOC_REG`，仍保留槽位用于溢出，槽位只在确实需要
  溢出时才计入 `stack_used`。

## 五、寄存器分配

### 5.1 角色固定

| 寄存器 | 用途 |
| --- | --- |
| R0 | helper 返回值、临时运算，绝不长期持有 |
| R1–R5 | helper 参数，调用前逐条装载 |
| R6–R9 | 可分配的标量值，被调用者保存 |
| R10 | 帧指针，只读 |
| R9 | 若需保留 `ctx` 指针则固定占用，不参与分配（`ir_emit.c` 的 `CTX`） |

`ctx` 是否常驻 R9 由 probe 类型决定：tracepoint 与 kprobe 都需要读参数，
因此默认占用，实际可分配为 R6–R8 三个。

### 5.2 线性扫描算法

输入：所有标量 `ir_value` 的 `[def_index, last_use]` 区间。

```
按 def_index 升序遍历值：
  1. 过期回收：把 last_use < 当前 def_index 的寄存器释放
  2. 若值为 IMM 或聚合类型 → 不分配寄存器
  3. 若有空闲寄存器 → 分配，标记 IR_LOC_REG
  4. 否则选择 last_use 最大的占用者溢出到其栈槽
     （溢出自己还是别人，取 last_use 较大者）
```

这是标准线性扫描，规模只有几十个值，复杂度无所谓。

### 5.3 调用边界的强制规则

寄存器分配必须服从 eBPF 调用约定，不能靠通用算法碰运气：

- 任何 `IR_HELPER/IR_MAP_*` 之前，活跃区间为**跨过该调用点**的值若位于
  R0–R5，必须先溢出到栈。
- 实现方式：把调用点视为“区间切分点”，跨调用的值只允许放在 R6–R9 或
  栈上；R0–R5 上的值区间不得跨越调用。
- helper 返回值立即 `MOV` 到目标位置，不在 R0 上停留。

### 5.4 溢出

- 溢出目标是该值自己的栈槽，不共享。
- 溢出后再次使用时按需在 `IR_LOAD` 回 R6–R9；若下一条指令就是使用点，
  直接以内存形式参与（eBPF 的 ALU 不支持内存源操作数，所以必须 reload，
  这点要在 emission 时显式处理）。

## 六、eBPF 特色数据结构

### 6.1 map 描述到内核对象的映射

语义分析的 `sema_map` 在 runtime build 阶段变为：

```c
typedef struct backend_map {
  const sema_map *decl;
  int fd;                    /* bpf_map_create 结果 */
  enum bpf_map_type type;    /* HASH / ARRAY / PERF_EVENT_ARRAY */
  uint32_t key_size;
  uint32_t value_size;
  uint32_t max_entries;
} backend_map;
```

映射规则：

| DSL | `bpf_map_type` | key_size | value_size | max_entries |
| --- | --- | --- | --- | --- |
| `map m: V[K];` | `BPF_MAP_TYPE_HASH` | `K` 对齐尺寸 | `V` 对齐尺寸 | 默认 1024 |
| `map m: V[int] @array;` | `BPF_MAP_TYPE_ARRAY` | 4 | `V` 对齐尺寸 | 需声明上界，见开放问题 |
| 事件输出 | `BPF_MAP_TYPE_PERF_EVENT_ARRAY` | 4 | 4 | CPU 数 |

注意 array map 的 `key_size` 在内核里固定为 4 字节，即使 DSL 的 `int` 是
8 字节， lowering 时必须把 key 截断为 u32，不能直接用 8 字节槽。

### 6.2 map 引用指令形态

`map_lookup_elem` 与 `map_update_elem` 的第一个参数是 map fd，需要用
**伪指令 `BPF_PSEUDO_MAP_FD` 的双指令加载**，`insn.h` 的
`ebpf_emit_mapld()` 已实现，IR 只需持有 `backend_map*`，emission 时取 fd。

```
ld_map_fd r1, map->fd        ; 两条指令
mov      r2, r10
add      r2, key_offset
call     BPF_FUNC_map_lookup_elem
jne      r0, 0, +1           ; 空指针检查不可省略
...        使用 r0
```

校验器要求 lookup 结果必须判空，IR 把判空作为固定序列发出，而不是让
用户写。

### 6.3 `count()` 的原子性

`m[k].count()` 展开为 lookup + 加一 + update 不是原子的，多 CPU 上会丢
计数。方案：

- 默认把 `count` 目标的 map 建成 `BPF_MAP_TYPE_PERCPU_HASH`，每个 CPU
  独立副本，避免竞争；用户态 dump 时按 CPU 聚合。
- 或者接受非精确计数并在文档注明。
- 推荐前者，代价是用户态读取逻辑要处理 per-cpu 值数组。

### 6.4 ring buffer 输出

`out()` 的输出链路（与 bpftrace 一致）：

1. lowering 按 `sema_record` 把字段写入 record 暂存区，头部带 8 字节
   call id。
2. `IR_EMIT` 发射 `bpf_ringbuf_output(ring_map, record, size, 0)`。
3. `ring_map` 是全局唯一的 `BPF_MAP_TYPE_RINGBUF`，由
   `ring_output_init()` 创建，fd 在 runtime build 时注入。
4. 用户态用 libbpf 的 `ring_buffer__poll` 读取，按 call id 选择格式串，
   再用 `sema_record` 的 `offset/size/conversion` 解码。

选择 ring buffer 而非 perf event array 的原因：它不依赖 perf_event，
在限制 `PERF_COUNT_SW_BPF_OUTPUT` 的环境（如部分容器内核）也能工作。

### 6.5 tracepoint 与 kprobe 的参数来源

| 来源 | 读取方式 |
| --- | --- |
| tracepoint `args->f` | `LDX` 自 `ctx + sema_type.offset`，按 `size` 选宽度；`const char *` 字段先取出地址再 `probe_read_str` |
| kprobe `argN` | 从 `pt_regs` 经 `arch_reg_arg(N)` 得到寄存器偏移，`LDXDW` 取址；只覆盖 C ABI 的 6 个寄存器参数（`di si dx cx r8 r9`） |
| kprobe `ptr->f` | `bpf_probe_read_kernel(dst, size, ptr + offset)` |

字符串字段区分“地址即数据”（tracepoint 的 `char comm[16]`）与
“地址是指针”（`const char *filename`），由 `kernel_field.kind` 与尺寸共同
决定，需要在 IR 里用不同的 op 或标志位区分。

## 七、运行时构建顺序

```
1. 创建 ring buffer map 与全部 sema_map，得到 fd 表
2. 注册 out() 记录（按 sema_record.id 索引，含 if 内的调用）
3. BEGIN：编译 → bpf_prog_load(RAW_TRACEPOINT) → BPF_PROG_TEST_RUN
4. 每个 trace probe：
   a. lowering + 分配 + emission 得到指令流
   b. 解析 traceid（tracepoint 读 tracefs 的 id 文件，kprobe 注册 kprobe event）
   c. 失败时只打印诊断并跳过该 probe，不结束进程
   d. bpf_prog_load()，失败时打印 verifier 日志；成功后 attach 到 perf event
5. END：编译 → load，先不运行
6. ring_output_loop()，用户态按 call id 与 sema_record 解码
7. 运行已加载的 END，drain ring 让 END 的输出先于 map 落地
8. dump map（`map_print`），直方图按 log2 桶渲染
```

per-CPU map 在 dump 时先按 CPU 求和：`bpf_map_lookup_elem` 对 per-CPU map
返回 `possible_cpus` 份 value 槽（每槽按 8 字节向上取整），`map_print` 用
`libbpf_num_possible_cpus()` 拿槽数再累加。槽数必须与内核一致，用
`_SC_NPROCESSORS_ONLN` 会少算离线 CPU 的槽。array map 的每个 key 都预先存在，
所以 dump 时跳过值为 0 的槽，否则会打印上千行未写入的 0。

map 必须先于程序加载创建，因为指令里要烧入 fd；BEGIN 排在任何 attach
之前，才能为后续 probe 预填 map。`BEGIN`/`END` 没有可 attach 的内核事件，
由用户态用 `BPF_PROG_TEST_RUN` 执行——这也是内核唯一允许用户态直接运行
的程序类型（raw tracepoint）。没有可 attach 的 probe 时（例如脚本只有
`BEGIN`/`END`），跳过 6 直接执行 7。

## 八、测试策略

每个阶段独立验证，不依赖内核：

1. **lowering**：AST + 手工构造的 sema_ctx → IR 序列快照比较。
2. **栈布局**：构造不同变量/record 组合，断言槽位偏移与 `stack_used`，
   验证临时槽复用确实生效。
3. **寄存器分配**：构造跨调用的区间，断言跨调用值不落在 R0–R5，
   溢出选择符合 last_use 规则。
4. **emission**：IR → 指令流，断言操作数、跳转回填、map 双指令加载、
   lookup 判空序列存在。
5. **汇编级 golden**：把 `struct bpf_insn[]` 打印成文本，与期望文件比较，
   覆盖 `examples/` 中的代表性脚本。
6. **真机冒烟**（可选，需 Linux）：`docker/run.sh --trace` 加载并运行，
   校验 verifier 通过。

## 九、实施顺序

1. IR 数据结构与 lowering（纯标量：字面量、变量、算术、比较、声明赋值）。
2. 栈布局 + 线性扫描寄存器分配，配套单元测试。
3. emission 与跳转回填，输出指令流文本。
4. helper 调用（pid/comm 等）与调用边界规则。
5. map 创建、lookup/update、`count()`。
6. `out()` 记录打包与 ring buffer 输出。
7. tracepoint/kprobe 字段读取与 `if`。
8. 运行时构建与用户态解码接通。

每一步保持可编译、可测试，优先让 `execve_calc.bs`（纯算术）端到端跑通。

## 十、开放问题

1. **array map 的容量**：`@array` 需要上界，是否引入
   `map lat: int[int] @array(1024);` 形式。
2. **`count()` 是否默认 per-cpu**：涉及用户态 dump 的聚合方式。
3. **同事件多 probe**：合并为一个 eBPF 程序可减少 map 查找开销，但需要
   在 lowering 前做 probe 分组。
4. **临时栈槽复用是否跨越 record 暂存区**：若 record 区与临时区共用，
   需要在 `out()` 期间禁止临时槽复用该区域。
5. **是否需要 `delete/clear` 方法**：影响 IR op 集合是否现在保留
   `IR_MAP_DELETE`。
