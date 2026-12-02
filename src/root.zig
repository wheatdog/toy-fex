//! toy-fex library root: CPU state, decoder, interpreter (later: IR + AArch64 emitter).
const std = @import("std");

pub const Reg = enum(u4) { rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15 };

pub const StepResult = enum { running, returned, exited };
pub const StepError = error{ OutOfBounds, UnknownOpcode, UnknownSyscall, WriteFailed, StepLimit };

const Rex = struct {
    w: bool = false, // width
    r: bool = false, // reg
    x: bool = false, // index
    b: bool = false, // base

    fn decode(byte: u8) Rex {
        return .{
            .w = (byte & 0b1000) != 0,
            .r = (byte & 0b0100) != 0,
            .x = (byte & 0b0010) != 0,
            .b = (byte & 0b0001) != 0,
        };
    }
};

const Flags = struct {
    zf: bool = false, // the result is 0.
    sf: bool = false, // the top bit of the result
    cf: bool = false, // an unsigned carry (add) or borrow (sub)
    of: bool = false, // signed overflow
};

const ModRM = struct {
    mod: u2,
    reg: u3,
    rm: u3,

    fn decode(byte: u8) ModRM {
        return .{
            .mod = @truncate(byte >> 6),
            .reg = @truncate((byte >> 3) & 0b111),
            .rm = @truncate(byte & 0b111),
        };
    }
};

const AluOp = enum { add, sub };

pub const Cpu = struct {
    out: ?*std.Io.Writer = null,
    exit_code: u8 = 0,
    flags: Flags = .{},
    regs: [16]u64 = @splat(0),
    rip: u64 = 0,
    mem: []u8,

    fn setFlags(self: *Cpu, result: u64, cf: bool, of: bool) void {
        self.flags.zf = (result == 0);
        self.flags.sf = ((result >> 63) != 0);
        self.flags.cf = cf;
        self.flags.of = of;
    }

    fn alu(self: *Cpu, op: AluOp, dst: u64, src: u64) u64 {
        if (op == .add) {
            const r = @addWithOverflow(dst, src);
            const sr = @addWithOverflow(@as(i64, @bitCast(dst)), @as(i64, @bitCast(src)));
            self.setFlags(r[0], r[1] != 0, sr[1] != 0);
            return r[0];
        } else {
            const r = @subWithOverflow(dst, src);
            const sr = @subWithOverflow(@as(i64, @bitCast(dst)), @as(i64, @bitCast(src)));
            self.setFlags(r[0], r[1] != 0, sr[1] != 0);
            return r[0];
        }
    }

    pub fn reg(self: *Cpu, r: Reg) *u64 {
        return &self.regs[@backingInt(r)];
    }

    pub fn step(self: *Cpu) StepError!StepResult {
        if (self.rip >= self.mem.len) {
            return error.OutOfBounds;
        }
        var rex: Rex = .{};
        var off: u64 = 0;
        const first = self.mem[self.rip];
        if (first >= 0x40 and first <= 0x4F) {
            rex = Rex.decode(first);
            off = 1;
        }

        if (self.rip + off >= self.mem.len) {
            return error.OutOfBounds;
        }
        const opcode = self.mem[self.rip + off];
        switch (opcode) {
            0xC3 => return .returned,
            0xB8...0xBF => {
                const index: u4 = @intCast((opcode - 0xB8) | (@as(u8, @intFromBool(rex.b)) << 3));
                const imm_at = self.rip + off + 1;
                if (rex.w) {
                    if (imm_at + 8 > self.mem.len) {
                        return error.OutOfBounds;
                    }
                    //    (`[0..8]` turns the slice into *[8]u8, which readInt needs)
                    const imm64 = std.mem.readInt(u64, self.mem[imm_at..][0..8], .little);
                    self.reg(@fromBackingInt(index)).* = imm64;
                    self.rip = imm_at + 8;
                } else {
                    if (imm_at + 4 > self.mem.len) {
                        return error.OutOfBounds;
                    }
                    const imm32 = std.mem.readInt(u32, self.mem[imm_at..][0..4], .little);
                    self.reg(@fromBackingInt(index)).* = imm32;
                    self.rip = imm_at + 4;
                }
                return .running;
            },
            0x01, 0x29, 0x39 => {
                if (!rex.w) {
                    return error.UnknownOpcode;
                }
                const modrm_at = self.rip + off + 1;
                if (modrm_at >= self.mem.len) {
                    return error.OutOfBounds;
                }
                const modrm = ModRM.decode(self.mem[modrm_at]);
                if (modrm.mod != @as(u2, 3)) {
                    return error.UnknownOpcode;
                }
                const rm_idx: u4 = modrm.rm | (@as(u4, @intFromBool(rex.b)) << 3);
                const reg_idx: u4 = modrm.reg | (@as(u4, @intFromBool(rex.r)) << 3);
                const dst = self.reg(@fromBackingInt(rm_idx)).*;
                const src = self.reg(@fromBackingInt(reg_idx)).*;
                const res = self.alu(if (opcode == 0x01) .add else .sub, dst, src);
                if (opcode != 0x39) {
                    self.reg(@fromBackingInt(rm_idx)).* = res;
                }
                self.rip += off + 2;
                return .running;
            },
            0xEB, 0x74, 0x75 => {
                if (off != 0) {
                    // REX has no meaning for short jumps
                    return error.UnknownOpcode;
                }
                const rel8_at = self.rip + 1;
                if (rel8_at >= self.mem.len) {
                    return error.OutOfBounds;
                }
                const rel8: i8 = @bitCast(self.mem[rel8_at]);
                var rel: i64 = 2;
                if (opcode == 0xEB) {
                    rel += rel8;
                } else if (opcode == 0x74 and self.flags.zf) {
                    rel += rel8;
                } else if (opcode == 0x75 and !self.flags.zf) {
                    rel += rel8;
                }

                self.rip +%= @bitCast(rel);
                return .running;
            },
            0x0F => {
                if (off != 0) {
                    // REX has no meaning for syscalls
                    return error.UnknownOpcode;
                }
                if (self.rip + 1 >= self.mem.len) {
                    return error.OutOfBounds;
                }
                if (self.mem[self.rip + 1] != 0x05) {
                    return error.UnknownOpcode;
                }

                switch (self.reg(.rax).*) {
                    1 => {
                        const fd = self.reg(.rdi).*;
                        if (fd != 1) {
                            // only support fd = 1
                            return error.UnknownSyscall;
                        }

                        const buf_at = self.reg(.rsi).*;
                        const count = self.reg(.rdx).*;
                        // FIXME: buf_at + count can overflow u64 (both are guest-controlled):
                        // panics in safe builds, wraps and bypasses this check in ReleaseFast.
                        // Use `buf_at > mem.len or count > mem.len - buf_at` (or @addWithOverflow),
                        // and add a test with rsi = maxInt(u64), rdx = 2 -> OutOfBounds.
                        if (buf_at + count > self.mem.len) {
                            return error.OutOfBounds;
                        }

                        if (self.out) |out| {
                            out.writeAll(self.mem[buf_at..][0..count]) catch return error.WriteFailed;
                            self.reg(.rax).* = count;
                        }

                        self.rip += 2;
                        return .running;
                    },
                    60 => {
                        self.exit_code = @truncate(self.reg(.rdi).*);
                        return .exited;
                    },
                    else => return error.UnknownSyscall,
                }
            },
            else => return error.UnknownOpcode,
        }
    }

    pub fn run(self: *Cpu, max_steps: usize) StepError!StepResult {
        for (0..max_steps) |_| {
            const r = try self.step();
            if (r != .running) {
                return r;
            }
        }
        return error.StepLimit;
    }
};

test "set and read a register" {
    var buf: [0]u8 = .{};
    var cpu: Cpu = .{ .mem = &buf };
    cpu.reg(.rdi).* = 1;
    try std.testing.expectEqual(@as(u64, 1), cpu.regs[7]);
}

test "ret returns .returned" {
    var buf = [_]u8{0xC3};
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectEqual(.returned, try cpu.step());
}

test "empty memory is out of bounds" {
    var buf = [_]u8{};
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectEqual(error.OutOfBounds, cpu.step());
}

test "unknown opcode" {
    var buf = [_]u8{0xFF};
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectEqual(error.UnknownOpcode, cpu.step());
}

test "mov set reg and advance rip" {
    var buf = [_]u8{ 0x48, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 1), cpu.regs[0]);
    try std.testing.expectEqual(@as(u64, 10), cpu.rip);
}

test "mov: byte order" {
    var buf = [_]u8{ 0x48, 0xBF, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11 };
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 0x1122334455667788), cpu.regs[7]);
}

test "mov: REX.B selects r8" {
    var buf = [_]u8{ 0x49, 0xB8, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 5), cpu.regs[8]);
    try std.testing.expectEqual(@as(u64, 0), cpu.regs[0]); // rax wasn't written
    try std.testing.expectEqual(@as(u64, 10), cpu.rip);
}

test "mov: imm32, zero-extension" {
    var buf = [_]u8{ 0xB8, 0x04, 0x03, 0x02, 0x01 };
    var cpu: Cpu = .{ .mem = &buf };
    cpu.regs[0] = 0xFFFF_FFFF_FFFF_FFFF; // to prove zero-extension
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 0x0102_0304), cpu.regs[0]);
    try std.testing.expectEqual(@as(u64, 5), cpu.rip);
}

test "mov: lone prefix" {
    var buf = [_]u8{0x49};
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectError(error.OutOfBounds, cpu.step());
}

test "mov: truncated imm64" {
    var buf = [_]u8{ 0x49, 0xB8, 0x05, 0x00 };
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectError(error.OutOfBounds, cpu.step());
}

test "mov: truncated imm32" {
    var buf = [_]u8{ 0xB8, 0x01 };
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectError(error.OutOfBounds, cpu.step());
}

test "add: all flag clear" {
    var buf = [_]u8{ 0x48, 0x01, 0xC8 };
    var cpu: Cpu = .{ .mem = &buf };
    cpu.regs[0] = 2;
    cpu.regs[1] = 3;
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 5), cpu.regs[0]);
    try std.testing.expectEqual(@as(u64, 3), cpu.rip);
    try std.testing.expectEqual(Flags{}, cpu.flags);
}

test "sub: zf is set" {
    var buf = [_]u8{ 0x48, 0x29, 0xC8 };
    var cpu: Cpu = .{ .mem = &buf };
    cpu.regs[0] = 3;
    cpu.regs[1] = 3;
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 0), cpu.regs[0]);
    try std.testing.expectEqual(@as(u64, 3), cpu.rip);
    try std.testing.expectEqual(Flags{ .zf = true }, cpu.flags);
}

test "cmp: cf and sf are set" {
    var buf = [_]u8{ 0x48, 0x39, 0xC8 };
    var cpu: Cpu = .{ .mem = &buf };
    cpu.regs[0] = 1;
    cpu.regs[1] = 2;
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 1), cpu.regs[0]);
    try std.testing.expectEqual(@as(u64, 3), cpu.rip);
    try std.testing.expectEqual(Flags{ .cf = true, .sf = true }, cpu.flags);
}

test "add: rax + r9" {
    var buf = [_]u8{ 0x4C, 0x01, 0xC8 };
    var cpu: Cpu = .{ .mem = &buf };
    cpu.regs[0] = 1;
    cpu.regs[9] = 2;
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 3), cpu.regs[0]);
    try std.testing.expectEqual(@as(u64, 3), cpu.rip);
    try std.testing.expectEqual(Flags{}, cpu.flags);
}

test "add: unsigned overflow" {
    var buf = [_]u8{ 0x48, 0x01, 0xC8 };
    var cpu: Cpu = .{ .mem = &buf };
    cpu.regs[0] = @as(u64, 0xFFFF_FFFF_FFFF_FFFF);
    cpu.regs[1] = 1;
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 0), cpu.regs[0]);
    try std.testing.expectEqual(@as(u64, 3), cpu.rip);
    try std.testing.expectEqual(Flags{ .zf = true, .cf = true }, cpu.flags);
}

test "add: signed overflow" {
    var buf = [_]u8{ 0x48, 0x01, 0xC8 };
    var cpu: Cpu = .{ .mem = &buf };
    cpu.regs[0] = @as(u64, 0x7FFF_FFFF_FFFF_FFFF);
    cpu.regs[1] = 1;
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 0x8000_0000_0000_0000), cpu.regs[0]);
    try std.testing.expectEqual(@as(u64, 3), cpu.rip);
    try std.testing.expectEqual(Flags{ .sf = true, .of = true }, cpu.flags);
}

test "add: no REX" {
    var buf = [_]u8{ 0x01, 0xC8 };
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectError(error.UnknownOpcode, cpu.step());
}

test "add: out of bound" {
    var buf = [_]u8{ 0x48, 0x01 };
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectError(error.OutOfBounds, cpu.step());
}

test "jmp: forward" {
    // EB 02: jmp +2. next = 0 + 2, target = 2 + 2 = 4 (the two 0x90 are skipped)
    var buf = [_]u8{ 0xEB, 0x02, 0x90, 0x90 };
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 4), cpu.rip);
}

test "jne: taken when zf clear" {
    // 75 02: jne +2. zf = 0 -> taken, target = 2 + 2 = 4
    var buf = [_]u8{ 0x75, 0x02, 0x90, 0x90 };
    var cpu: Cpu = .{ .mem = &buf, .flags = Flags{ .zf = false } };
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 4), cpu.rip);
}

test "jne: falls through when zf set" {
    // 75 02: jne +2. zf = 1 -> not taken, rip = next instruction = 2
    var buf = [_]u8{ 0x75, 0x02, 0x90, 0x90 };
    var cpu: Cpu = .{ .mem = &buf, .flags = Flags{ .zf = true } };
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 2), cpu.rip);
}

test "je: taken" {
    // 74 02: je +2. zf = 1 -> taken, target = 2 + 2 = 4
    var buf = [_]u8{ 0x74, 0x02, 0x90, 0x90 };
    var cpu: Cpu = .{ .mem = &buf, .flags = Flags{ .zf = true } };
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 4), cpu.rip);
}

test "je: not taken" {
    // 74 02: je +2. zf = 0 -> not taken, rip = next instruction = 2
    var buf = [_]u8{ 0x74, 0x02, 0x90, 0x90 };
    var cpu: Cpu = .{ .mem = &buf, .flags = Flags{ .zf = false } };
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 2), cpu.rip);
}

test "jmp: backward" {
    // starts at rip = 2: EB FC is jmp -4 (0xFC = -4). next = 2 + 2 = 4, target = 4 - 4 = 0
    var buf = [_]u8{ 0x90, 0x90, 0xEB, 0xFC };
    var cpu: Cpu = .{ .mem = &buf, .rip = 2 };
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 0), cpu.rip);
}

test "jmp: to itself" {
    // EB FE: jmp -2 (0xFE = -2). next = 2, target = 2 - 2 = 0: the classic infinite loop, one step lands back at 0
    var buf = [_]u8{ 0xEB, 0xFE };
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 0), cpu.rip);
}

test "jmp: truncated offset" {
    // opcode only, no rel8 byte: the offset read is out of bounds
    var buf = [_]u8{0xEB};
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectError(error.OutOfBounds, cpu.step());
}

test "jmp: before address 0 wraps, next fetch fails" {
    // EB FC at rip = 0: target = 2 - 4 = -2, wraps to 2^64 - 2 (+%). The jump itself succeeds;
    // the next step()'s fetch check (rip >= mem.len) rejects the wrapped address
    var buf = [_]u8{ 0xEB, 0xFC };
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqual(@as(u64, 0xFFFF_FFFF_FFFF_FFFE), cpu.rip);
    try std.testing.expectError(error.OutOfBounds, cpu.step());
}

test "jmp: REX prefix unsupported" {
    // 48 EB 02: REX before a short jump is meaningless here, so the decoder rejects it
    var buf = [_]u8{ 0x48, 0xEB, 0x02, 0x90, 0x90 };
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectError(error.UnknownOpcode, cpu.step());
}

test "syscall: write to fd 1" {
    // mem layout: [0] = 0F 05, [10..12] = "Hi"  (use a 12-byte buffer)
    var buf: [12]u8 = @splat(0);
    buf[0] = 0x0F;
    buf[1] = 0x05;
    @memcpy(buf[10..12], "Hi");
    var out_buf: [16]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_buf);
    var cpu: Cpu = .{ .mem = &buf, .out = &w };
    cpu.reg(.rax).* = 1;
    cpu.reg(.rdi).* = 1;
    cpu.reg(.rsi).* = 10;
    cpu.reg(.rdx).* = 2;
    try std.testing.expectEqual(.running, cpu.step());
    try std.testing.expectEqualStrings("Hi", w.buffered());
    try std.testing.expectEqual(@as(u64, 2), cpu.rip);
    try std.testing.expectEqual(@as(u64, 2), cpu.reg(.rax).*);
}

test "syscall: write with buffer past end of memory" {
    // 0F 05 with rax = 1, rdi = 1, rsi/rdx such that rsi + rdx > mem.len
    var buf = [_]u8{ 0x0F, 0x05 };
    var out_buf: [16]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_buf);
    var cpu: Cpu = .{ .mem = &buf, .out = &w };
    cpu.reg(.rax).* = 1;
    cpu.reg(.rdi).* = 1;
    cpu.reg(.rsi).* = 10;
    cpu.reg(.rdx).* = 2;
    try std.testing.expectError(error.OutOfBounds, cpu.step());
}

test "syscall: write to unsupported fd" {
    // rax = 1, rdi = 3 (valid buffer otherwise)
    var buf = [_]u8{ 0x0F, 0x05 };
    var cpu: Cpu = .{ .mem = &buf };
    cpu.reg(.rax).* = 1;
    cpu.reg(.rdi).* = 3;
    try std.testing.expectError(error.UnknownSyscall, cpu.step());
}

test "syscall: exit" {
    // 0F 05 with rax = 60, rdi = 7
    // expect step() == .exited and cpu.exit_code == 7
    // also check rax is still 60 (exit does not return a value)
    var buf = [_]u8{ 0x0F, 0x05 };
    var cpu: Cpu = .{ .mem = &buf };
    cpu.reg(.rax).* = 60;
    cpu.reg(.rdi).* = 7;
    try std.testing.expectEqual(.exited, cpu.step());
    try std.testing.expectEqual(7, cpu.exit_code);
    try std.testing.expectEqual(60, cpu.reg(.rax).*);
}

test "syscall: exit status keeps low 8 bits" {
    // rax = 60, rdi = 0x1_07  -> exit_code == 7
    var buf = [_]u8{ 0x0F, 0x05 };
    var cpu: Cpu = .{ .mem = &buf };
    cpu.reg(.rax).* = 60;
    cpu.reg(.rdi).* = 0x1_07;
    try std.testing.expectEqual(.exited, cpu.step());
    try std.testing.expectEqual(7, cpu.exit_code);
    try std.testing.expectEqual(60, cpu.reg(.rax).*);
}

test "syscall: unknown number" {
    var buf = [_]u8{ 0x0F, 0x05 };
    var cpu: Cpu = .{ .mem = &buf };
    cpu.reg(.rax).* = 999;
    try std.testing.expectError(error.UnknownSyscall, cpu.step());
}

test "syscall: truncated 0F" {
    var buf = [_]u8{0x0F};
    var cpu: Cpu = .{ .mem = &buf };
    cpu.reg(.rax).* = 1;
    try std.testing.expectError(error.OutOfBounds, cpu.step());
}

test "syscall: 0F followed by an unknown byte" {
    // mem = { 0x0F, 0x00 } -> expectError(error.UnknownOpcode, cpu.step())
    var buf = [_]u8{ 0x0F, 0x00 };
    var cpu: Cpu = .{ .mem = &buf };
    cpu.reg(.rax).* = 1;
    try std.testing.expectError(error.UnknownOpcode, cpu.step());
}

test "syscall: REX prefix unsupported" {
    // mem = { 0x48, 0x0F, 0x05 } -> expectError(error.UnknownOpcode, cpu.step())
    var buf = [_]u8{ 0x48, 0x0F, 0x05 };
    var cpu: Cpu = .{ .mem = &buf };
    cpu.reg(.rax).* = 1;
    try std.testing.expectError(error.UnknownOpcode, cpu.step());
}

test "run: step limit" {
    var buf = [_]u8{ 0xEB, 0xFE };
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectError(error.StepLimit, cpu.run(5));
}

test "run: return" {
    var buf = [_]u8{0xC3};
    var cpu: Cpu = .{ .mem = &buf };
    try std.testing.expectEqual(.returned, cpu.run(5));
}
