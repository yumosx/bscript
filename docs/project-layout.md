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
| `docs/` | 使用指南与项目文档 |
| `build/` | 编译器、目标文件、依赖文件和测试程序 |
| `.github/workflows/` | 持续集成配置 |

## 命名与依赖约定

- C 源码使用小写字母和下划线命名，例如 `test_lexer.c`。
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
make test     # 构建并运行 build/tests/run_tests
make clean    # 删除 build/
make check    # 检查代码格式并运行静态分析
make fmt      # 格式化项目源码和测试代码
```

可以通过标准变量覆盖编译配置：

```shell
make CC=clang CFLAGS="-Wall -Wextra -g -O0"
```

根 Makefile 统一维护源文件发现、头文件搜索路径、依赖生成和构建产物位置。CI 与本地开发使用相同的命令，避免维护多套相互漂移的构建规则。
