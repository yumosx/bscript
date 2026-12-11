# bscript

[English](README.md) | 简体中文

**bscript 是一个基于 eBPF 指令集的动态追踪领域特定语言（DSL）。** 它可以直接编译并加载追踪程序，无需依赖 LLVM 或 bpftrace。

## 特性

- **轻量**：编译器和解析器均为手工实现，不依赖 Yacc、LLVM 等外部编译工具，适合资源受限的环境。
- **易读**：变量声明、算术运算、条件判断和函数调用采用接近通用编程语言的语法。
- **兼容旧内核**：优先使用成熟的 eBPF 能力，避免强制依赖较新的内核特性。
- **两种探针**：支持 tracepoint 和 kprobe。tracepoint 的接口相对稳定，建议优先使用。

> bscript 仍在开发中。当前版本聚焦基础追踪能力，并非 bpftrace 的完整替代品。

## 快速开始

### 环境要求

- Linux 操作系统；
- C 编译器和 `make`；
- 加载 eBPF 程序所需的权限，通常使用 `sudo`；
- 已挂载 debugfs，路径为 `/sys/kernel/debug/tracing`；
- 使用 kprobe 读取内核结构体字段时，需要内核 BTF 信息。

检查 tracepoint 和 BTF 是否可用：

```shell
test -r /sys/kernel/debug/tracing/events/syscalls/sys_enter_execve/format
test -r /sys/kernel/btf/vmlinux
```

第一条命令适用于 tracepoint；第二条命令适用于需要解析内核结构体的 kprobe。

### 构建并运行

```shell
git clone https://github.com/yumosx/bscript.git
cd bscript
make
sudo ./build/bscript examples/tracepoint/open_exit.bs
```

`bscript` 接收一个脚本路径作为参数。程序会持续追踪事件，按 `Ctrl-C` 停止；停止后会输出已创建的 map。

也可以直接运行内置示例：

```shell
sudo ./build/bscript examples/tracepoint/mmap.bs
```

## 基本语法

### 声明探针

tracepoint 使用 `probe 类别:事件` 声明。类别名和事件名都按脚本原文使用，两者必须对应 `/sys/kernel/debug/tracing/events/` 下的真实目录。系统调用的目录名是 `syscalls`（复数），所以写 `syscalls`，不要写 `syscall`：

```shell
ls /sys/kernel/debug/tracing/events/          # syscalls、sched、net、exceptions 等
```

```c
probe syscalls:sys_enter_execve {
    out("%s\n", "hello, world");
}

probe net:net_dev_start_xmit {
    out("%s\n", "network transmit");
}
```

kprobe 使用 `kprobe 函数名` 声明：

```c
kprobe dev_queue_xmit {
    out("%s\n", comm());
}
```

不再需要在脚本开头声明 `#类别;`，同一脚本可以混用不同类别的 tracepoint 和 kprobe。

### Hello, World

```c
BEGIN {
    out("%s\n", "start tracing execve");
}

probe syscalls:sys_enter_execve {
    out("pid: %d, comm: %s\n", pid(), comm());
}
```

- `probe 类别:事件` 声明 tracepoint，`kprobe 函数名` 声明内核动态探针。
- `BEGIN` 是特殊代码块，在脚本开始运行时执行一次，适合打印表头或提示信息。
- `out()` 将事件数据发送到用户态并格式化输出。目前支持 `%d`（整数）和 `%s`（字符串），也支持宽度、左对齐等格式，例如 `%-18d`。

### 变量与运算符

`:=` 用于声明变量，`=` 用于给已存在的变量赋值。同一次探针里重复声明同名变量会报错。

```c
probe syscalls:sys_enter_execve {
    a := 4 * 2;
    b := 4 + 2;
    c := 4 - 2;
    d := 4 / 2;

    out("a: %d, b: %d, c: %d, d: %d\n", a, b, c, d);
}
```

支持 `+`、`-`、`*`、`/` 算术运算，以及 `==`、`>`、`>=`、`<`、`<=` 比较运算。

### 条件语句

```c
probe syscalls:sys_enter_mmap {
    len := args->len;

    if (len > 0) {
        out("%s requested %d bytes\n", comm(), len);
    }
}
```

### 循环语句

`for (变量 : 起点..终点)` 是计数循环，终点是开区间，所以 `0..3` 依次取 0、1、2。为了让 eBPF 校验器证明回边会终止，当前后端要求两个边界都是编译期可求值的 `INT` 表达式。

```c
probe syscalls:sys_enter_execve {
    for (i : 0..3) {
        out("i: %d, comm: %s\n", i, comm());
    }
}
```

循环变量按 `:=` 的规则声明在当前探针里，循环结束后仍然可见，两个循环可以复用同名的循环变量。循环最多嵌套 4 层，内层不能复用外层的循环变量。`for (变量 : map)` 的遍历写法语法上可用，但目前运行时只支持区间。

### 内置函数

| 函数 | 返回值 |
| --- | --- |
| `pid()` | 当前进程 ID |
| `tid()` | 当前线程 ID |
| `uid()` / `gid()` | 当前用户 ID / 用户组 ID |
| `cpu()` | 当前 CPU 编号 |
| `comm()` | 当前进程名称 |
| `ns()` | 当前内核时间，单位为纳秒 |
| `secs()` | 当前内核时间，单位为秒 |
| `bns()` | 系统启动后经过的时间，单位为纳秒 |
| `strcmp(a, b)` | 按字节比较两个字符串：相等为 `0`，否则给出首个不同字节的符号 |

`strcmp()` 不会读过较短的那个字符串：它比较 `min(size(a), size(b))` 个字节，
与 bpftrace 的规则相同。比较按字节展开，每字节四条指令；展开后的程序变大时，
程序缓冲区自动扩容。

示例：

```c
probe syscalls:sys_enter_execve {
    out("pid: %d, cpu: %d, comm: %s\n", pid(), cpu(), comm());
}
```

## 读取探针参数

### tracepoint 参数

通过 `args->字段名` 读取 tracepoint 参数。编译器会读取事件的 `format` 文件，确定字段偏移和类型；当前支持整数和字符串参数。

例如，查看 `sys_enter_mmap` 的可用字段：

```shell
sudo cat /sys/kernel/debug/tracing/events/syscalls/sys_enter_mmap/format
```

然后读取其中的 `len` 和 `fd`：

```c
probe syscalls:sys_enter_mmap {
    len := args->len;
    fd := args->fd;

    out("%-18d %-16s len: %-14d fd: %-12d\n", pid(), comm(), len, fd);
}
```

字段名称必须与 `format` 文件一致，不能将其他事件的字段照搬到当前事件。

### kprobe 参数与结构体

使用 `kprobe 函数名` 声明 kprobe。通过 `arg0` 或 `arg1` 读取函数参数，并使用强制类型转换访问结构体字段。

```c
kprobe dev_queue_xmit {
    sk := (sk_buff*) arg0;
    out("comm: %s, len: %d\n", comm(), sk->len);
}
```

bscript 使用内核 BTF 获取结构体字段偏移。kprobe 依赖内核函数签名和结构体布局，不同内核版本之间可能存在差异，因此建议优先使用 tracepoint。

## BPF map

map 可以按名称在多个探针之间共享。map 已经由顶层的 `map` 语句声明过，所以向它写值
是赋值，使用 `=`：

```c
probe syscalls:sys_enter_open {
    enter[pid()] = args->filename;
}

probe syscalls:sys_exit_open {
    ret := args->ret;
    out("%-18d %-16s %-6d %s\n", pid(), comm(), ret, enter[pid()]);
}
```

在索引之后用点号调用 map 方法：`map[键].count()`。方法名跟在 `.` 后面，不会和读取 tracepoint 参数的 `->` 混淆。map 的初始计数值为 0，每次事件发生后增加 1：

```c
probe syscalls:sys_enter_execve {
    map[comm()].count();
}
```

使用 map 计数时无需在每次事件中调用 `out()`；按 `Ctrl-C` 停止脚本后，bscript 会在用户态输出 map 的键和值。

计数的 map 是 per-CPU 的：每个 CPU 各存一份值，累加因此不需要原子指令，两个 CPU
也不会互相覆盖，打印时再把各 CPU 的副本相加。也可以直接声明这种存储：

```c
map cnt: int[int] @percpu_hash;    /* 每个 CPU 一个 value 槽 */
map bins: int[int] @percpu_array;  /* 同上，但底层是数组 */
```

四种 kind 是 `hash`（默认）、`array`、`percpu_hash`、`percpu_array`。per-CPU 的
map 只能存 `int`：字符串读回来时需要挑某个 CPU 的副本，语义不成立。

`map[键].hist()` 则是直方图：内核按键值取 `1 + floor(log2(值))` 分桶，
无论数值怎么分布 map 都只有几十项，退出时按桶画成条形图，负数落入 `< 0` 桶。

```c
probe syscalls:sys_exit_execve {
    latency[comm()].hist();
}
```

直方图只在退出时打印，不能当作普通值读取或赋值。

`BEGIN` 与 `END` 各执行一次，都不在内核里跑：`BEGIN` 在任何 probe attach 之前，
`END` 在跟踪停止之后、打印 map 之前。它们没有可 attach 的事件，因此不能使用
`pid()` 等依赖当前进程的内建函数。

## 开发与测试

```shell
make          # 构建 build/bscript
make test     # 运行单元测试
make clean    # 删除所有构建产物
make check    # 检查代码格式并运行 cppcheck
make fmt      # 使用 clang-format 格式化代码
```

非 Linux 机器（macOS、Windows）用 `docker/` 里的环境编译和测试，镜像自带 Linux
工具链与内核 uapi 头文件：

```shell
./docker/run.sh make test     # 在容器里构建并运行单元测试
./docker/run.sh               # 进入交互 shell
```

详见 [docker/README.md](docker/README.md)。

项目按职责划分目录：

```text
bscript/
├── src/               # 编译器与运行时实现
├── include/bscript/   # 项目头文件
├── tests/             # 单元测试、测试支持代码和测试头文件
├── examples/          # tracepoint 与 kprobe 示例
├── docs/              # 使用指南和项目文档
├── build/             # 构建产物，不纳入版本控制
└── Makefile           # 统一构建入口
```

详细约定见[项目结构说明](docs/project-layout.md)。

## 示例脚本

仓库提供了面向不同子系统的脚本：

- [内存追踪](examples/tracepoint/mmap.bs)：记录 `mmap` 的长度和文件描述符；
- [文件打开](examples/tracepoint/open.bs)：记录打开文件的路径；
- [缺页异常](examples/tracepoint/fault.bs)：按进程统计用户态缺页异常；
- [内核缺页处理](examples/kprobe/file_fault.bs)：通过 kprobe 统计触发 `filemap_fault` 的进程；
- [计数循环](examples/tracepoint/loop.bs)：用 `for` 循环把同一条事件按序号打印多次。

更多示例见 [`examples/tracepoint/`](examples/tracepoint/) 和 [`examples/kprobe/`](examples/kprobe/)，分类说明见[工具指南](docs/tools-zh.md)。

## 许可证

本项目采用 [Apache License 2.0](LICENSE)。
