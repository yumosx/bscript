# bscript

English | [简体中文](README-zh.md)

**bscript is a domain-specific language (DSL) for dynamic tracing based on the eBPF instruction set.** It compiles and loads tracing programs without depending on LLVM or bpftrace.

## Features

- **Lightweight**: the compiler and parser are implemented from scratch, without external compiler frameworks such as Yacc or LLVM.
- **Familiar syntax**: variables, arithmetic, conditions, and function calls resemble general-purpose programming languages.
- **Older-kernel support**: bscript focuses on established eBPF capabilities rather than requiring the latest kernel features.
- **Two probe types**: tracepoints and kprobes are supported. Prefer tracepoints where possible because their interfaces are more stable.

> bscript is under active development. It currently provides basic tracing capabilities and is not a complete replacement for bpftrace.

## Quick start

### Requirements

- Linux;
- A C compiler and `make`;
- Permission to load eBPF programs, usually by running with `sudo`;
- debugfs mounted at `/sys/kernel/debug/tracing`;
- Kernel BTF information for kprobes that access structure fields.

Check tracepoint and BTF availability:

```shell
test -r /sys/kernel/debug/tracing/events/syscalls/sys_enter_execve/format
test -r /sys/kernel/btf/vmlinux
```

The first check applies to tracepoints. The second applies to kprobes that need to parse kernel structures.

### Build and run

```shell
git clone https://github.com/yumosx/bscript.git
cd bscript
make
sudo ./build/bscript examples/tracepoint/open_exit.vnt
```

`bscript` accepts one script path as its argument. It continues tracing until you press `Ctrl-C`, then prints the maps created by the script.

You can also run one of the included examples:

```shell
sudo ./build/bscript examples/tracepoint/mmap.vnt
```

## Language basics

### Select an event category

Start a script with `#category;`. The category corresponds to a directory under `/sys/kernel/debug/tracing/events/`.

```c
#syscalls;

probe sys_enter_execve {
    out("%s\n", "hello, world");
}
```

Use `#syscalls;` for system calls and `#kprobe;` for kprobes. All probes in one script use the same event category.

### Hello, World

```c
#syscalls;

BEGIN {
    out("%s\n", "start tracing execve");
}

probe sys_enter_execve {
    out("pid: %d, comm: %s\n", pid(), comm());
}
```

- `probe` declares a probe for the named event or kernel function.
- `BEGIN` is a special block that runs once when the script starts. Use it for headers or informational messages.
- `out()` sends event data to user space and formats it. It currently supports `%d` for integers and `%s` for strings, including width and alignment such as `%-18d`.

### Variables and operators

Declare variables with `:=`. Reassignment of ordinary variables is not currently supported.

```c
#syscalls;

probe sys_enter_execve {
    a := 4 * 2;
    b := 4 + 2;
    c := 4 - 2;
    d := 4 / 2;

    out("a: %d, b: %d, c: %d, d: %d\n", a, b, c, d);
}
```

Arithmetic operators `+`, `-`, `*`, and `/` are supported, as are the comparison operators `==`, `>`, `>=`, `<`, and `<=`.

### Conditional statements

```c
#syscalls;

probe sys_enter_mmap {
    len := args->len;

    if (len > 0) {
        out("%s requested %d bytes\n", comm(), len);
    }
}
```

### Built-in functions

| Function | Return value |
| --- | --- |
| `pid()` | Current process ID |
| `tid()` | Current thread ID |
| `uid()` / `gid()` | Current user ID / group ID |
| `cpu()` | Current CPU number |
| `comm()` | Current process name |
| `ns()` | Current kernel time in nanoseconds |
| `secs()` | Current kernel time in seconds |
| `bns()` | Time since boot in nanoseconds |

Example:

```c
#syscalls;

probe sys_enter_execve {
    out("pid: %d, cpu: %d, comm: %s\n", pid(), cpu(), comm());
}
```

## Read probe arguments

### Tracepoint arguments

Read tracepoint arguments with `args->field`. The compiler reads the event's `format` file to determine field offsets and types. Integer and string arguments are currently supported.

For example, inspect the fields available for `sys_enter_mmap`:

```shell
sudo cat /sys/kernel/debug/tracing/events/syscalls/sys_enter_mmap/format
```

Then read its `len` and `fd` fields:

```c
#syscalls;

probe sys_enter_mmap {
    len := args->len;
    fd := args->fd;

    out("%-18d %-16s len: %-14d fd: %-12d\n", pid(), comm(), len, fd);
}
```

Field names must match the event's `format` file. Do not copy a field from one event to another without checking it.

### Kprobe arguments and structures

Select kprobes with `#kprobe;`. Access function arguments through `arg0` or `arg1`. Cast a pointer before accessing structure fields.

```c
#kprobe;

probe dev_queue_xmit {
    sk := (sk_buff*) arg0;
    out("comm: %s, len: %d\n", comm(), sk->len);
}
```

bscript uses kernel BTF to resolve structure-field offsets. Kprobes depend on kernel function signatures and structure layouts, which can differ between kernel versions. Prefer tracepoints when a suitable one is available.

## BPF maps

Maps can be shared by name across probes. Put keys in square brackets and use `:=` to store a value:

```c
#syscalls;

probe sys_enter_open {
    enter[pid()] := args->filename;
}

probe sys_exit_open {
    ret := args->ret;
    out("%-18d %-16s %-6d %s\n", pid(), comm(), ret, enter[pid()]);
}
```

Use `|> count()` to count events with the same key. The initial count is zero and increases by one for each event:

```c
#syscalls;

probe sys_enter_execve {
    map[comm()] |> count();
}
```

You do not need to call `out()` for every counted event. When you stop the script with `Ctrl-C`, bscript prints the map keys and values in user space.

## Development and testing

```shell
make          # Build build/bscript
make test     # Run unit tests
make clean    # Remove all build artifacts
make check    # Check formatting and run cppcheck
make fmt      # Format code with clang-format
```

The repository is organized by responsibility:

```text
bscript/
├── src/               # Compiler and runtime implementation
├── include/bscript/   # Project headers
├── tests/             # Unit tests, support code, and test headers
├── examples/          # Tracepoint and kprobe examples
├── docs/              # Usage guides and project documentation
├── build/             # Generated artifacts; not version-controlled
└── Makefile           # Unified build entry point
```

See the [project layout guide](docs/project-layout.md) for the directory conventions.

## Examples

The repository includes scripts for several subsystems:

- [Memory tracing](examples/tracepoint/mmap.vnt): record `mmap` lengths and file descriptors;
- [File opens](examples/tracepoint/open.vnt): record opened file paths;
- [Page faults](examples/tracepoint/fault.vnt): count user-space page faults by process;
- [Kernel fault handling](examples/kprobe/file_fault.vnt): use a kprobe to count processes entering `filemap_fault`.

See [`examples/tracepoint/`](examples/tracepoint/) and [`examples/kprobe/`](examples/kprobe/) for more examples. Chinese descriptions are available in the [tool guide](docs/tools-zh.md).

## License

This project is licensed under the [MIT License](LICENSE).
