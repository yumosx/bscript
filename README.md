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
sudo ./build/bscript examples/tracepoint/open_exit.bs
```

`bscript` accepts one script path as its argument. It continues tracing until you press `Ctrl-C`, then prints the maps created by the script.

You can also run one of the included examples:

```shell
sudo ./build/bscript examples/tracepoint/mmap.bs
```

## Language basics

### Declare probes

Declare tracepoints with `probe category:event`. The category and the event are used exactly as written, so the pair must name a directory under `/sys/kernel/debug/tracing/events/`. System calls live in the `syscalls` directory, so write `syscalls`, not `syscall`:

```shell
ls /sys/kernel/debug/tracing/events/          # syscalls, sched, net, exceptions, ...
```

```c
probe syscalls:sys_enter_execve {
    out("%s\n", "hello, world");
}

probe net:net_dev_start_xmit {
    out("%s\n", "network transmit");
}
```

Declare kprobes with `kprobe function`:

```c
kprobe dev_queue_xmit {
    out("%s\n", comm());
}
```

A script-level `#category;` declaration is no longer needed. Tracepoints from different categories and kprobes can be mixed in one script.

### Hello, World

```c
BEGIN {
    out("%s\n", "start tracing execve");
}

probe syscalls:sys_enter_execve {
    out("pid: %d, comm: %s\n", pid(), comm());
}
```

- `probe category:event` declares a tracepoint, while `kprobe function` declares a dynamic kernel probe.
- `BEGIN` is a special block that runs once when the script starts. Use it for headers or informational messages.
- `out()` sends event data to user space and formats it. It currently supports `%d` for integers and `%s` for strings, including width and alignment such as `%-18d`.

### Variables and operators

`:=` declares a variable, `=` assigns to one that already exists. Declaring the
same name twice in one probe is an error.

```c
probe syscalls:sys_enter_execve {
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
probe syscalls:sys_enter_mmap {
    len := args->len;

    if (len > 0) {
        out("%s requested %d bytes\n", comm(), len);
    }
}
```

### Loops

`for (var : start..end)` is a counted loop with an exclusive end, so `0..3` runs for 0, 1 and 2. Both bounds must be compile-time `INT` expressions so the eBPF verifier can prove the back edge terminates.

```c
probe syscalls:sys_enter_execve {
    for (i : 0..3) {
        out("i: %d, comm: %s\n", i, comm());
    }
}
```

The loop variable is declared in the probe like a `:=` variable and stays visible after the loop, so two loops may reuse the same name. Loops nest at most 4 deep, and an inner loop cannot reuse the variable of an enclosing one. `for (var : map)` parses, but only a range is supported.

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
| `strcmp(a, b)` | Byte-wise string comparison: `0` when equal, otherwise the sign of the first difference |

`strcmp()` never reads past the shorter string: it compares `min(size(a),
size(b))` bytes, the rule bpftrace applies. The comparison is unrolled into four
instructions per byte, and the program buffer grows to hold the result.

Example:

```c
probe syscalls:sys_enter_execve {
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
probe syscalls:sys_enter_mmap {
    len := args->len;
    fd := args->fd;

    out("%-18d %-16s len: %-14d fd: %-12d\n", pid(), comm(), len, fd);
}
```

Field names must match the event's `format` file. Do not copy a field from one event to another without checking it.

### Kprobe arguments and structures

Declare a kprobe with `kprobe function`. Access function arguments through `arg0` or `arg1`. Cast a pointer before accessing structure fields.

```c
kprobe dev_queue_xmit {
    sk := (sk_buff*) arg0;
    out("comm: %s, len: %d\n", comm(), sk->len);
}
```

bscript uses kernel BTF to resolve structure-field offsets. Kprobes depend on kernel function signatures and structure layouts, which can differ between kernel versions. Prefer tracepoints when a suitable one is available.

## BPF maps

Maps can be shared by name across probes. A map is already declared by its
top-level `map` line, so storing into it is an assignment with `=`, not a
declaration:

```c
probe syscalls:sys_enter_open {
    enter[pid()] = args->filename;
}

probe syscalls:sys_exit_open {
    ret := args->ret;
    out("%-18d %-16s %-6d %s\n", pid(), comm(), ret, enter[pid()]);
}
```

Call a map method after the index: `map[key].count()`. The method name follows a dot, so it cannot be confused with the `->` field access of tracepoint arguments. The initial count is zero and increases by one for each event:

```c
probe syscalls:sys_enter_execve {
    map[comm()].count();
}
```

You do not need to call `out()` for every counted event. When you stop the script with `Ctrl-C`, bscript prints the map keys and values in user space.

A counted map is per-CPU: every CPU keeps its own copy of the value, so the
increment needs no atomics and two CPUs can never overwrite each other's count.
The copies are summed when the map is printed. The declaration can ask for that
storage directly:

```c
map cnt: int[int] @percpu_hash;    /* one value slot per CPU */
map bins: int[int] @percpu_array;  /* the same, over an array */
```

The four kinds are `hash` (default), `array`, `percpu_hash` and
`percpu_array`. A per-CPU map must hold `int` values: reading a string back
would mean choosing one CPU's copy.

`map[key].hist()` fills a histogram instead: the kernel buckets the key by
`1 + floor(log2(value))`, so the map stays small however the values are spread,
and the buckets are drawn as bars. Negative values land in the `< 0` bucket.

```c
probe syscalls:sys_exit_execve {
    latency[comm()].hist();
}
```

A histogram is printed on exit; it cannot be read or assigned as a value.

`BEGIN` and `END` run once, outside the kernel: `BEGIN` before the probes are
attached, `END` after tracing stops and before the maps are printed. They have
no event to attach to, so they cannot use `pid()` and friends.

## Development and testing

```shell
make          # Build build/bscript
make test     # Run unit tests
make clean    # Remove all build artifacts
make check    # Check formatting and run cppcheck
make fmt      # Format code with clang-format
```

On non-Linux hosts (macOS, Windows) use the Docker environment; it provides the
Linux toolchain and kernel uapi headers:

```shell
./docker/run.sh make test     # build and test inside the container
./docker/run.sh               # interactive shell
```

See [docker/README.md](docker/README.md) for details.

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

- [Memory tracing](examples/tracepoint/mmap.bs): record `mmap` lengths and file descriptors;
- [File opens](examples/tracepoint/open.bs): record opened file paths;
- [Page faults](examples/tracepoint/fault.bs): count user-space page faults by process;
- [Kernel fault handling](examples/kprobe/file_fault.bs): use a kprobe to count processes entering `filemap_fault`;
- [Counted loop](examples/tracepoint/loop.bs): use a `for` loop to print one event several times with its index.

See [`examples/tracepoint/`](examples/tracepoint/) and [`examples/kprobe/`](examples/kprobe/) for more examples. Chinese descriptions are available in the [tool guide](docs/tools-zh.md).

## License

This project is licensed under the [Apache License 2.0](LICENSE).
