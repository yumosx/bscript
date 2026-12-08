# 解析器语法与语法树约定

本文说明 `src/parser.c` 接受的脚本语法、语法树（AST）的约定，以及后续语义分析如何接入。构建与运行方法见 [README](../README-zh.md)，目录职责见 [项目结构](project-layout.md)。

## 语法

脚本由若干顶层项（item）组成，项之间不需要分隔符：

```text
program     := item+
item        := "probe" IDENT ":" IDENT block
             | "kprobe" IDENT block
             | ("BEGIN" | "END") block
             | "map" IDENT ":" IDENT "[" IDENT "]" ("@" IDENT)? ";"
block       := "{" statement* "}"
statement   := "if" "(" expression ")" block ("else" (block | statement))?
             | "unroll" INT block
             | "for" "(" IDENT ":" expression ".." expression ")" block
             | "for" "(" IDENT ":" IDENT ")" block
             | IDENT ":=" (cast | expression) ";"
             | lvalue "=" expression ";"
             | expression ";"
cast        := "(" IDENT "*" ")" IDENT
lvalue      := IDENT | IDENT "[" expression ("," expression)* "]"
expression  := INT | STRING | IDENT | expression "(" arguments ")"
             | expression "[" arguments "]"
             | expression "[" arguments "]" "." IDENT "(" arguments ")"
             | expression infix expression
arguments   := (expression ("," expression)*)?
```

`:=` 只用于声明变量：它的左侧必须是标识符。map 的名字来自顶层
`map 名称: 值类型[键类型];`，因此向 map 写值是赋值，用 `=`；对 map 用 `:=`
会得到「already declared at top level; use '='」的诊断。`=` 的左侧可以是变量
（必须已用 `:=` 声明）或 map 下标。解析器两种写法都接受，区分放在语义分析，
这样报错能带上脚本位置。

`probe 类别:事件` 的类别名与事件名按脚本原文拼成 `类别/事件`，解析器不做任何改名、补全或别名替换。该字符串随后被直接当作 `/sys/kernel/debug/tracing/events/<名>/id` 和 `.../format` 的路径，因此脚本必须写内核里真实存在的目录名。系统调用的目录是 `syscalls`（复数），写成 `syscall` 会得到 `syscall/...` 并在打开路径时失败。

改名这类“猜用户意图”的处理不放在解析器：解析器只负责语法，类别是否真实存在由后续读取内核路径的阶段判断，避免隐藏的语义转换。

### 运算符优先级

从低到高依次绑定，同级运算符左结合：

| 运算符 | 含义 |
| --- | --- |
| `==` | 相等比较 |
| `<` `<=` `>` `>=` | 大小比较 |
| `+` `-` | 加减 |
| `*` `/` | 乘除 |
| `->` | 字段访问，例如 `args->len` |

后缀形式 `f(...)`、`map[...]` 和 `map[...].方法(...)` 的优先级高于所有中缀运算符，因此 `args->len * 2` 表示 `(args->len) * 2`。

### map 声明

map 必须在顶层显式声明，首次赋值不再隐式创建：

```c
map enter: str[int];              // hash：key 为 int，value 为 str
map hits: int[str];               // hash：key 为 str，value 为 int
map lat: int[int] @array;         // array：key 必须是 int
map cnt: int[int] @percpu_hash;   // 每个 CPU 一个 value 槽
map bins: int[int] @percpu_array; // 每个 CPU 一个槽，底层是数组
```

- 读法与索引一致：`enter[pid()]` 取出的是 value，因此声明写成
  `enter: value类型[key类型]`，value 在前，key 在方括号里。
- 默认类别是 `hash`，`@` 后缀可写 `array`、`percpu_hash` 或
  `percpu_array`；`@hash` 可显式写出。
- 声明生成 `NODE_MAP_DECL`，`name` 为 map 名，`map_decl.kind` 为类别名
  （省略时为 `hash`），`map_decl.key_type` 与 `map_decl.value_type` 保留
  类型名原文，`map_decl.pos` 记录 `map` 关键字的位置。
- 解析器不校验类别名与类型名是否受支持，这属于语义分析。
- `map` 不是保留字：只有顶层出现 `map IDENT` 序列时才按声明解析，
  因此 `map := 1;` 和 `map[1] = 2;` 仍是合法语句。

### map 方法调用

map 的方法写在索引之后，用点号连接：

```c
probe syscalls:sys_enter_execve {
    map[comm()].count();
}
```

- 去掉早期版本的管道运算符 `|>`；`|` 现在不是合法字符，`a |> b` 会报语法错误。
- 点号左边必须是 map。对普通变量、函数调用结果或字面量写 `.方法()` 会直接报错，例如 `a.count()` 和 `pid().count()`。
- 方法名后必须跟括号，`map[键].count;` 是语法错误，避免把字段访问和方法调用混为一谈。
- 语法树里它是 `NODE_EXPR`，`expr.opcode` 为 `OP_METHOD`，`expr.left` 是 map 节点，`expr.right` 是方法调用节点。解析器不检查方法名是否存在，方法是否受支持由语义分析阶段判断。

### 语句与表达式分离

声明（`:=`）和赋值（`=`）是语句，不是运算符。解析器不会在表达式中隐式定义符号，符号的引入位置因此总是明确的，语义分析可以按语句顺序处理作用域。

强制类型转换只允许出现在声明右侧，形式为 `名字 := (类型*) argN;`。

## 语法树约定

语法树由 [include/bscript/ast.h](../include/bscript/ast.h) 定义，要点如下：

- 所有节点通过 `node_*_new()` 构造。构造函数返回已清零的节点，`name`、`next`、`parent` 与 `annot` 始终有确定值，语义分析不会读到未初始化内存。
- 构造函数接管传入的字符串和子节点。
- `next` 只表示“同一列表中的下一个元素”，例如语句列表、调用参数、map key、记录字段。构造函数产生的节点 `next` 恒为 `NULL`。
- 调用节点是 `NODE_CALL`（`name` 为函数名，`call.args` 为参数），map 节点是 `NODE_MAP`（`name` 为 map 名，`map.args` 为 key）。解析器不会把一个 `NODE_VAR` 就地改写成其他类型，节点的类型在整条编译流程中保持不变。
- `free_node()` 释放整棵子树并包含节点自身，`free_node_list()` 释放整条 `next` 列表。

| 节点类型 | 有效载荷 |
| --- | --- |
| `NODE_PROBE`、`NODE_KPROBE`、`NODE_TEST` | `probe.name`、`probe.stmts`、`probe.traceid` |
| `NODE_IF` | `iff.cond`、`iff.then`、`iff.els` |
| `NODE_UNROLL` | `unroll.count`、`unroll.stmts` |
| `NODE_FOR` | `for_loop.var`、`for_loop.start`、`for_loop.end`、`for_loop.iterable`、`for_loop.stmts` |
| `NODE_DEC` | `dec.var`、`dec.expr` |
| `NODE_ASSIGN` | `assign.op`、`assign.lval`、`assign.expr` |
| `NODE_EXPR` | `expr.opcode`、`expr.left`、`expr.right` |
| `NODE_CALL` | `name`、`call.args` |
| `NODE_MAP` | `name`、`map.args` |
| `NODE_REC` | `rec.args` |
| `NODE_CAST` | `cast.name`、`cast.value` |
| `NODE_VAR`、`NODE_STR` | `name` |
| `NODE_INT` | `integer` |
| `NODE_MAP_DECL` | `name`、`map_decl.kind`、`map_decl.key_type`、`map_decl.value_type`、`map_decl.pos` |

每个节点另有 `pos`，记录该构造第一个 token 的行列号，供诊断使用。

## 错误处理

`parse_program()` 解析失败时返回 `NULL` 且不会终止进程，`parser_error()` 给出第一个错误的描述，包含期望的语法结构、实际读到的词法单元和词法单元序号。调用方始终持有解析器，需要调用 `parser_destroy()` 释放解析器和词法器。

`if` 与 `unroll` 目前只有语法与语法树支持，`else` 分支、`NODE_UNROLL` 与 `NODE_ASSIGN` 的类型标注和代码生成仍需在中间表示阶段补齐。语义分析已实现，见 [semantic-analysis.md](semantic-analysis.md)。

`for` 有区间与可迭代对象两种写法，解析器两者都接受，并按形状填
`NODE_FOR`：区间写法填 `start`、`end`，可迭代写法只填 `iterable`，两者互斥。
`..` 是一个独立词法单元（`TOKEN_RANGE`），因此 `a.b` 的字段访问不受影响。
哪种写法能编译由语义分析决定：目前只有区间可用，见
[semantic-analysis.md](semantic-analysis.md)。

## 测试

```shell
make test
```

- `tests/unit/test_lexer.c`：词法单元分类。
- `tests/unit/test_parser.c`：单个语法结构到语法树的映射，以及错误信息。
- `tests/unit/test_parser_integration.c`：整段脚本到语法树 S-表达式 的对照表、错误表、`examples/` 全量脚本回归，以及生成的大脚本。

新增或修改语法时，先运行下面的命令得到新的期望值，确认差异符合预期后再更新测试表：

```shell
./build/tests/test_parser_integration --dump
```
