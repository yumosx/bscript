# bscript 工具指南

本文按内核子系统介绍追踪思路和 bscript 示例。关于构建、运行方法和语言语法，请先阅读 [README](../README-zh.md)。

## 使用示例

在项目根目录构建编译器：

```shell
make
```

将本文示例保存为 `.vnt` 文件，然后运行：

```shell
sudo ./build/bscript path/to/example.vnt
```

也可以直接运行仓库中的脚本，例如：

```shell
sudo ./build/bscript examples/tracepoint/mmap.vnt
```

脚本会持续运行，按 `Ctrl-C` 停止。tracepoint 的可用字段取决于当前内核，可通过以下命令检查：

```shell
sudo cat /sys/kernel/debug/tracing/events/类别/事件名/format
```

> 追踪会带来额外开销。请先在测试环境验证脚本，再用于生产环境。

## 内存

### mmap：记录内存映射请求

`mmap(2)` 在调用进程的虚拟地址空间中创建映射：

```c
void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset);
```

| 参数 | 说明 |
| --- | --- |
| `addr` | 期望的映射起始地址；通常传 `NULL`，由内核选择地址 |
| `length` | 映射长度，单位为字节 |
| `prot` | 映射区域的访问权限，如 `PROT_READ`、`PROT_WRITE` |
| `flags` | 映射属性；必须指定 `MAP_SHARED` 或 `MAP_PRIVATE` |
| `fd` | 被映射文件的文件描述符 |
| `offset` | 文件内偏移，通常是页大小的整数倍 |

下面的脚本记录发起 `mmap` 的进程、映射长度和文件描述符：

```c
#syscalls;

BEGIN {
    out("%-18s %-16s %-14s %-12s\n", "PID", "COMM", "LEN", "FD");
}

probe sys_enter_mmap {
    len := args->len;
    fd := args->fd;

    out("%-18d %-16s %-14d %-12d\n", pid(), comm(), len, fd);
}
```

对应脚本：[`examples/tracepoint/mmap.vnt`](../examples/tracepoint/mmap.vnt)。

### brk：统计堆扩展调用

应用程序的堆可以通过 `brk(2)` 系统调用扩展。`sbrk(2)` 通常由 C 库实现，内部仍使用 `brk(2)`。

下面的脚本输出调用进程，并按进程名统计调用次数：

```c
#syscalls;

BEGIN {
    out("%-18s %-16s\n", "PID", "COMM");
}

probe sys_enter_brk {
    map[comm()] |> count();
    out("%-18d %-16s\n", pid(), comm());
}
```

对应脚本：[`examples/tracepoint/brk.vnt`](../examples/tracepoint/brk.vnt)。

### vmscan：观察内存回收

`vmscan` 相关 tracepoint 可以观察内核回收内存页的活动，包括 `kswapd` 在内存压力下释放页面以便重用的过程。

可用事件位于 `/sys/kernel/debug/tracing/events/vmscan/`。使用前应先查看目标事件的 `format` 文件，再选择需要读取的字段。

### page_fault_user：统计用户态缺页异常

下面的脚本记录发生用户态缺页异常的进程，并按进程名计数：

```c
#exceptions;

BEGIN {
    out("%-18s %-16s\n", "PID", "COMM");
}

probe page_fault_user {
    map[comm()] |> count();
    out("%-18d %-16s\n", pid(), comm());
}
```

对应脚本：[`examples/tracepoint/fault.vnt`](../examples/tracepoint/fault.vnt)。

## 文件系统

### ext4_da_write_begin：记录延迟分配写入

`ext4_da_write_begin` 是 ext4 开始延迟分配写入时触发的 tracepoint。下面的示例读取其中的 `len` 字段：

```c
#ext4;

BEGIN {
    out("%-18s %-16s %-14s\n", "PID", "COMM", "LEN");
}

probe ext4_da_write_begin {
    len := args->len;
    out("%-18d %-16s %-14d\n", pid(), comm(), len);
}
```

对应脚本：[`examples/tracepoint/ext.vnt`](../examples/tracepoint/ext.vnt)。

### sys_enter_open：记录打开的文件

```c
#syscalls;

BEGIN {
    out("%-18s %-16s %s\n", "PID", "COMM", "FILE");
}

probe sys_enter_open {
    filename := args->filename;
    out("%-18d %-16s %s\n", pid(), comm(), filename);
}
```

`open(2)` 与 `openat(2)` 是不同的系统调用。如果还需要追踪 `openat(2)`，请检查其 `format` 文件并使用对应的字段。

对应脚本：[`examples/tracepoint/open.vnt`](../examples/tracepoint/open.vnt)。

### sys_enter_sync：记录数据同步调用

`sync(2)` 将修改过的文件系统数据写回磁盘。下面的脚本记录调用该接口的进程：

```c
#syscalls;

probe sys_enter_sync {
    out("pid: %d, comm: %s\n", pid(), comm());
}
```

### sys_enter_read：记录文件读取请求

`sys_enter_read` 的 tracepoint 参数包含文件描述符，但不直接包含文件路径。下面的示例读取 `fd`：

```c
#syscalls;

BEGIN {
    out("%-18s %-16s %-8s\n", "PID", "COMM", "FD");
}

probe sys_enter_read {
    fd := args->fd;
    out("%-18d %-16s %-8d\n", pid(), comm(), fd);
}
```

如果需要把文件描述符转换为文件路径，可以采用两种方式：

1. 从当前任务的文件描述符表查找对应的 `file` 结构体。这种方式依赖 `task_struct` 等内核内部结构，不同内核版本之间可能不兼容。
2. 同时追踪 `open(2)` 等系统调用，以进程 ID 和文件描述符为键保存路径，处理 `read(2)` 时再查询。这种方式会增加探针和 map 的开销，但通常更稳定。

## 网络

### net_dev_start_xmit：观察数据包发送

`net_dev_start_xmit` tracepoint 在网络设备开始发送数据包时触发。下面的脚本按进程名统计事件：

```c
#net;

BEGIN {
    out("%s\n", "Tracing net_dev_start_xmit. Press Ctrl-C to stop.");
}

probe net_dev_start_xmit {
    map[comm()] |> count();
}
```

对应脚本：[`examples/tracepoint/net_dev.vnt`](../examples/tracepoint/net_dev.vnt)。

### consume_skb 与 kfree_skb：观察 skb 释放

`consume_skb` 和 `kfree_skb` 可用于观察 socket buffer（skb）的释放。下面的脚本按进程名统计 `consume_skb` 事件：

```c
#skb;

BEGIN {
    out("%s\n", "Tracing consume_skb. Press Ctrl-C to stop.");
}

probe consume_skb {
    map[comm()] |> count();
}
```

统计 `kfree_skb` 时只需更换探针名称：

```c
#skb;

probe kfree_skb {
    map[comm()] |> count();
}
```

这些事件只能说明 skb 被释放，不能单独据此判断数据包异常丢失。分析丢包时还需要结合释放原因、协议栈路径和其他网络指标。

对应脚本：[`examples/tracepoint/consume_skb.vnt`](../examples/tracepoint/consume_skb.vnt)。

## 安全与审计

### sys_enter_renameat2：记录重命名操作

下面的脚本记录调用 `renameat2(2)` 的进程和原路径，可用于观察文件重命名行为：

```c
#syscalls;

probe sys_enter_renameat2 {
    oldname := args->oldname;
    out("pid: %d, comm: %s, oldname: %s\n", pid(), comm(), oldname);
}
```

该脚本记录的是系统调用入口，不代表重命名已经成功。如需确认结果，还应同时追踪对应的退出事件并检查返回值。

对应脚本：[`examples/tracepoint/rname_ex.vnt`](../examples/tracepoint/rname_ex.vnt)。
