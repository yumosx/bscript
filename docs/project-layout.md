# 项目结构

本项目采用按职责分层的 C 项目结构。构建入口、源码、测试和示例相互独立，避免目录之间循环依赖。

## 目录职责

| 路径 | 职责 |
| --- | --- |
| `src/` | 编译器、代码生成器、eBPF 加载与运行时实现 |
| `include/bscript/` | 项目头文件；与 `src/` 中的模块对应 |
| `tests/unit/` | 单元测试，每个文件聚焦一个模块 |
| `tests/support/` | 仅供测试使用的支持代码 |
| `tests/include/` | 仅供测试使用的头文件 |
| `examples/tracepoint/` | tracepoint 示例脚本 |
| `examples/kprobe/` | kprobe 示例脚本 |
| `docs/` | 使用指南与项目文档；[parser-grammar.md](parser-grammar.md) 描述语法、语法树约定与错误模型，[semantic-analysis.md](semantic-analysis.md) 描述语义分析的类型契约与检查点，[ir-design.md](ir-design.md) 描述中间表示、寄存器与栈分配及 eBPF 数据结构 |
| `build/` | 编译器、目标文件、依赖文件和测试程序 |
| `.github/workflows/` | 持续集成配置 |

## 核心模块

| 模块 | 职责 |
| --- | --- |
| `lexer`、`parser`、`ast` | 词法分析、语法分析和语法树 |
| `sema` | 语义分析：独立类型表、作用域、map 声明与诊断，AST 只读 |
| `kernel_types` | 可注入的内核类型信息：tracefs format 与 BTF 字段解析 |
| `insn`、`op`、`bpf_program` | eBPF 指令宏、DSL 运算符与 eBPF 程序缓冲 |
| `arch` | `pt_regs` 寄存器表：kprobe 的 `argN` 到栈内偏移的映射 |
| `bpf_sys` | `bpf()` 系统调用封装：program load、map 创建与遍历 |
| `kernel` | 程序加载后的 attach、tracefs id 与 BTF 解析 |
| `ring_buffer`、`record_print` | ring buffer 读取与 `out()` 记录解码 |
| `map_print` | 退出时打印 map：普通聚合排序输出，`hist()` 渲染直方图 |
| `memory`、`vector`、`text` | 内存、动态数组、字符串与文件基础能力 |
| `log` | 日志和错误处理 |
| `main` | 命令行入口和程序生命周期 |

旧的语义分析与中间表示已删除（`semantic`、`symbol_table`、`builtins`、
`ir`、`codegen`）。新的语义分析见 `sema` 模块与
[semantic-analysis.md](semantic-analysis.md)。`main` 目前运行前端与语义
分析并输出 `文件:行:列` 诊断；中间表示与代码生成仍未实现，其方案见 [ir-design.md](ir-design.md)，不生成
eBPF 程序。

## 命名与依赖约定

- C 源码使用完整、明确的小写下划线名称，例如 `symbol_table.c`，不使用 `ut`、`func`、`gen` 等含糊缩写。
- 项目头文件的保护宏统一使用 `BSCRIPT_<MODULE>_H`。
- 基础模块不得反向依赖编译器、代码生成或内核模块。
- `vector` 不拥有元素所有权；`vector_destroy()` 只释放容器，元素由调用方释放。
- 模块公开声明放在 `include/bscript/`；仅供内部使用的声明不要放入公共头文件。
- 项目源码可以依赖 `include/bscript/`，测试可以依赖项目头文件和 `tests/include/`。
- 生产代码不得依赖 `tests/` 或 `examples/`。
- 示例按探针类型放入 `examples/tracepoint/` 或 `examples/kprobe/`。
- 文档中的路径以当前 Markdown 文件为基准，运行命令以项目根目录为工作目录。
- 新增的测试源码和示例无需登记到 Makefile；新增源码目录时才需要调整构建规则。

## 构建约定

所有命令均在项目根目录执行：

```shell
make          # 构建 build/bscript
make test     # 构建并运行 tests/unit/ 下的所有测试程序
make clean    # 删除 build/
make check    # 检查头文件、代码格式并运行静态分析
make check-headers  # 逐个验证公共头文件可以独立编译
make fmt      # 格式化项目源码和测试代码
```

可以通过标准变量覆盖编译配置：

```shell
make CC=clang CFLAGS="-Wall -Wextra -g -O0"
```

根 Makefile 统一维护源文件发现、头文件搜索路径、依赖生成和构建产物位置。CI 与本地开发使用相同的命令，避免维护多套相互漂移的构建规则。

代码格式由根目录 `.clang-format` 统一约定：2 空格缩进、80 列、系统头文件与项目头文件分组。公共头文件必须自包含，不得依赖其他头文件的传递包含；循环依赖应通过前置声明或调整依赖方向消除。

日志级别通过 `BSCRIPT_LOG_LEVEL` 设置，可选值为 `warn`、`info` 和 `debug`，默认值为 `info`。
