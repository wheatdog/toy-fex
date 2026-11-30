---
name: zig-0-17
description: Zig 0.17 syntax/API cheat sheet for this project (pinned 0.17.1). Use when writing or fixing Zig code or build.zig, especially when an error looks like a renamed or removed API.
---

# Zig 0.17 cheat sheet

Condensed from https://github.com/zigcc/skills (`zig-0-17`, targets 0.17.0, MIT per its frontmatter), reviewed
2026-11-30. Not official. **If this file and the compiler or std source disagree, the compiler wins**:
`zig env` prints `.std_dir` (std source); `zig std` serves the std docs; language reference is under the
install's `doc/langref.html`. Release notes: https://ziglang.org/download/0.17.0/release-notes.html

## Old to new
| Old (0.16) | New (0.17) |
|---|---|
| `@intFromEnum(v)` / `@enumFromInt(n)` | `@backingInt(v)` / `@fromBackingInt(n)` (type inferred; `zig fmt` migrates) |
| `[1]T{v} ** N` | `const a: [N]T = @splat(v);` |
| `@bitCast` on `extern struct`/`extern union` | `@ptrCast(&val).*` (via `*align(1) const T`) or an `extern union` |
| `void{}` | `{}` |
| `errdefer \|err\| ...` | helper fn plus `catch \|err\|` |
| `i0` | `u0` |
| `@cImport` | external `translate_c` package (`zig fetch --save git+https://codeberg.org/ziglang/translate-c`) |
| `std.heap.DebugAllocator` | `std.heap.SafeAllocator` (`.init(backing, .{})`, `deinit()` returns leak count) |
| `std.heap.StackFallbackAllocator(N)` | `std.heap.BufferFirstAllocator.init(&buf, fallback)` |
| `std.fmt.allocPrint(a, ...)` | `a.print(...)` / `a.printSentinel(..., 0)` |
| `list.getLastOrNull()` / `getLast()` | `list.last()` (`?T`) / `list.last().?`; new `lastPtr()` |
| `std.bit_set.IntegerBitSet` etc. | `std.bit_set.Integer/Array/Static/Dynamic`; `.empty` / `.full` |
| `@typeInfo(S).@"struct".fields` | `field_names`, `field_types`, `field_attrs` (struct-of-arrays) |
| `std.builtin.OptimizeMode` | `std.lang.Optimize` (`.debug .safe .fast .small`) |
| `builtin.cpu/os/abi` | `builtin.target.cpu/os/abi` |
| `@hasDecl` true for private decls in same file | `pub` decls only |
| `b.args` + `run.addArgs` | `run.addPassthruArgs()` |
| `b.build_root` | `b.root` |
| `b.findProgram` | `b.findProgramLazy` |
| `std.DoublyLinkedList.pop` | `popLast` |

New: `@divCeil`; slices with comptime-known length coerce to array pointers (`slice.*` yields an array).

## Idioms
```zig
pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    const arena = init.arena.allocator();
    try std.Io.File.stdout().writeStreamingAll(io, "hello\n");
    const args = try init.minimal.args.toSlice(arena);
    _ = args;
}
```
Tests: use `std.testing.allocator` (leak-checked); `SafeAllocator` for manual leak checks.

## Porting order
`zig fmt` first, then replace `**`, audit `@bitCast`, fix std renames, then `build.zig`.
Run both `zig build test` and `zig build`; lazy analysis can hide a removed API in a rarely-built branch.

## Common errors
- `binary operator '*' has whitespace on one side, but not the other`: that is `**`; use `@splat`.
- `no member named 'getLastOrNull'`: use `last()`.
- `expected 5 arguments, found 7` on `@Struct`: use the SoA form (`@Struct(layout, BackingInt, names, types, attrs)`).
- `cannot @bitCast from 'extern struct'`: see table.
