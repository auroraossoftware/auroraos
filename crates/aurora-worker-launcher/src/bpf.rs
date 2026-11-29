//! Minimal, auditable classic BPF (cBPF) instruction builder for Seccomp filters.
//!
//! Contains zero `unsafe` code. Performs strict compile-time / build-time validation of
//! instruction counts, forward-only jump targets, separate 8-bit conditional vs. 32-bit
//! unconditional (`BPF_JA`) jump offsets, label resolution, and `BPF_RET` termination.

use std::fmt;

/// Maximum instructions permitted by the Linux kernel classic BPF verifier.
pub const BPF_MAXINSNS: usize = 4096;

/// Unconditional jump operation code (`BPF_JA`).
pub const BPF_JA: u16 = 0x00;
/// Bitwise AND ALU operation code (`BPF_AND`).
pub const BPF_AND: u16 = 0x50;
/// Greater-than jump operation code (`BPF_JGT`).
pub const BPF_JGT: u16 = 0x20;
/// Greater-or-equal jump operation code (`BPF_JGE`).
pub const BPF_JGE: u16 = 0x30;

/// Symbolic forward jump target within a [`BpfBuilder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Label(usize);

#[derive(Clone, Copy, Debug)]
enum JumpKind {
    Conditional {
        jt: Option<Label>,
        jf: Option<Label>,
    },
    Unconditional {
        target: Label,
    },
}

#[derive(Clone, Copy, Debug)]
struct PendingJump {
    insn_idx: usize,
    kind: JumpKind,
}

/// Errors produced when constructing or validating a cBPF filter program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BpfError {
    EmptyProgram,
    TooManyInstructions {
        count: usize,
        max: usize,
    },
    InvalidLabel(usize),
    DuplicateLabel(usize),
    UnresolvedLabel(usize),
    BackwardJump {
        from: usize,
        to: usize,
        label: usize,
    },
    JumpOutOfBounds {
        from: usize,
        to: usize,
        len: usize,
    },
    ConditionalJumpOverflow {
        from: usize,
        offset: usize,
    },
    UnconditionalJumpOverflow {
        from: usize,
        offset: usize,
    },
    MissingFinalReturn,
    MalformedInstruction {
        index: usize,
        reason: &'static str,
    },
}

impl fmt::Display for BpfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyProgram => write!(f, "BPF program must not be empty"),
            Self::TooManyInstructions { count, max } => {
                write!(
                    f,
                    "BPF program has {count} instructions, exceeding limit {max}"
                )
            }
            Self::InvalidLabel(id) => write!(f, "Invalid BPF label ID {id}"),
            Self::DuplicateLabel(id) => write!(f, "BPF label {id} bound more than once"),
            Self::UnresolvedLabel(id) => write!(f, "Unresolved BPF label {id}"),
            Self::BackwardJump { from, to, label } => {
                write!(
                    f,
                    "Backward or self-referential jump from {from} to {to} (label {label})"
                )
            }
            Self::JumpOutOfBounds { from, to, len } => {
                write!(
                    f,
                    "Jump from {from} targets out-of-bounds PC {to} (len={len})"
                )
            }
            Self::ConditionalJumpOverflow { from, offset } => {
                write!(
                    f,
                    "Conditional jump at {from} has relative offset {offset} exceeding 8-bit u8::MAX (255)"
                )
            }
            Self::UnconditionalJumpOverflow { from, offset } => {
                write!(
                    f,
                    "Unconditional BPF_JA at {from} has relative offset {offset} exceeding u32::MAX"
                )
            }
            Self::MissingFinalReturn => {
                write!(f, "BPF program must end with a BPF_RET instruction")
            }
            Self::MalformedInstruction { index, reason } => {
                write!(f, "Malformed BPF instruction at index {index}: {reason}")
            }
        }
    }
}

impl std::error::Error for BpfError {}

/// Safe, auditable builder for classic BPF programs (`Vec<libc::sock_filter>`).
#[derive(Debug, Default)]
pub struct BpfBuilder {
    insns: Vec<libc::sock_filter>,
    labels: Vec<Option<usize>>,
    pending_jumps: Vec<PendingJump>,
}

impl BpfBuilder {
    /// Creates an empty BPF builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Allocates a new unresolved forward label.
    pub fn new_label(&mut self) -> Label {
        let id = self.labels.len();
        self.labels.push(None);
        Label(id)
    }

    /// Binds `label` to the current program counter (next instruction index).
    pub fn bind_label(&mut self, label: Label) -> Result<(), BpfError> {
        let slot = self
            .labels
            .get_mut(label.0)
            .ok_or(BpfError::InvalidLabel(label.0))?;
        if slot.is_some() {
            return Err(BpfError::DuplicateLabel(label.0));
        }
        *slot = Some(self.insns.len());
        Ok(())
    }

    /// Appends a non-branching BPF statement (`jt = 0`, `jf = 0`).
    pub fn stmt(&mut self, code: u16, k: u32) -> Result<(), BpfError> {
        if self.insns.len() >= BPF_MAXINSNS {
            return Err(BpfError::TooManyInstructions {
                count: self.insns.len() + 1,
                max: BPF_MAXINSNS,
            });
        }
        self.insns.push(libc::sock_filter {
            code,
            jt: 0,
            jf: 0,
            k,
        });
        Ok(())
    }

    /// Emits `BPF_LD | BPF_W | BPF_ABS` loading a 32-bit word at `offset` in `seccomp_data`.
    pub fn ld_abs_w(&mut self, offset: u32) -> Result<(), BpfError> {
        let code = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
        self.stmt(code, offset)
    }

    /// Emits `BPF_ALU | BPF_AND | BPF_K` masking accumulator `A` with `mask`.
    pub fn alu_and_k(&mut self, mask: u32) -> Result<(), BpfError> {
        let code = (libc::BPF_ALU as u16) | BPF_AND | (libc::BPF_K as u16);
        self.stmt(code, mask)
    }

    /// Emits `BPF_RET | BPF_K` returning constant action `ret_val`.
    pub fn ret_k(&mut self, ret_val: u32) -> Result<(), BpfError> {
        let code = (libc::BPF_RET | libc::BPF_K) as u16;
        self.stmt(code, ret_val)
    }

    /// Emits a conditional jump (`BPF_JMP | op | BPF_K`) using symbolic forward labels.
    ///
    /// `None` encodes fall-through to the immediately following instruction (`offset = 0`).
    pub fn jump_if(
        &mut self,
        op: u16,
        k: u32,
        jt: Option<Label>,
        jf: Option<Label>,
    ) -> Result<(), BpfError> {
        if self.insns.len() >= BPF_MAXINSNS {
            return Err(BpfError::TooManyInstructions {
                count: self.insns.len() + 1,
                max: BPF_MAXINSNS,
            });
        }
        let insn_idx = self.insns.len();
        let code = (libc::BPF_JMP as u16) | op | (libc::BPF_K as u16);
        self.insns.push(libc::sock_filter {
            code,
            jt: 0,
            jf: 0,
            k,
        });
        self.pending_jumps.push(PendingJump {
            insn_idx,
            kind: JumpKind::Conditional { jt, jf },
        });
        Ok(())
    }

    /// Emits an unconditional forward jump (`BPF_JMP | BPF_JA`) with a 32-bit `k` offset.
    pub fn jump_to(&mut self, target: Label) -> Result<(), BpfError> {
        if self.insns.len() >= BPF_MAXINSNS {
            return Err(BpfError::TooManyInstructions {
                count: self.insns.len() + 1,
                max: BPF_MAXINSNS,
            });
        }
        let insn_idx = self.insns.len();
        let code = (libc::BPF_JMP as u16) | BPF_JA;
        self.insns.push(libc::sock_filter {
            code,
            jt: 0,
            jf: 0,
            k: 0,
        });
        self.pending_jumps.push(PendingJump {
            insn_idx,
            kind: JumpKind::Unconditional { target },
        });
        Ok(())
    }

    fn resolve_forward_offset(&self, from: usize, label: Label) -> Result<usize, BpfError> {
        let target_pc = self
            .labels
            .get(label.0)
            .copied()
            .ok_or(BpfError::InvalidLabel(label.0))?
            .ok_or(BpfError::UnresolvedLabel(label.0))?;

        if target_pc <= from {
            return Err(BpfError::BackwardJump {
                from,
                to: target_pc,
                label: label.0,
            });
        }
        if target_pc >= self.insns.len() {
            return Err(BpfError::JumpOutOfBounds {
                from,
                to: target_pc,
                len: self.insns.len(),
            });
        }
        Ok(target_pc - (from + 1))
    }

    /// Resolves all symbolic jumps and validates the resulting program before returning it.
    pub fn build(mut self) -> Result<Vec<libc::sock_filter>, BpfError> {
        if self.insns.is_empty() {
            return Err(BpfError::EmptyProgram);
        }
        if self.insns.len() > BPF_MAXINSNS {
            return Err(BpfError::TooManyInstructions {
                count: self.insns.len(),
                max: BPF_MAXINSNS,
            });
        }

        // Verify all allocated labels were bound to valid in-bounds PCs
        for (id, pos) in self.labels.iter().enumerate() {
            match pos {
                None => return Err(BpfError::UnresolvedLabel(id)),
                Some(pc) if *pc >= self.insns.len() => {
                    return Err(BpfError::JumpOutOfBounds {
                        from: *pc,
                        to: *pc,
                        len: self.insns.len(),
                    });
                }
                Some(_) => {}
            }
        }

        // Resolve conditional (8-bit jt/jf) and unconditional (32-bit BPF_JA k) offsets separately
        for pj in &self.pending_jumps {
            match pj.kind {
                JumpKind::Conditional { jt, jf } => {
                    let jt_off = match jt {
                        Some(lbl) => {
                            let rel = self.resolve_forward_offset(pj.insn_idx, lbl)?;
                            u8::try_from(rel).map_err(|_| BpfError::ConditionalJumpOverflow {
                                from: pj.insn_idx,
                                offset: rel,
                            })?
                        }
                        None => 0,
                    };
                    let jf_off = match jf {
                        Some(lbl) => {
                            let rel = self.resolve_forward_offset(pj.insn_idx, lbl)?;
                            u8::try_from(rel).map_err(|_| BpfError::ConditionalJumpOverflow {
                                from: pj.insn_idx,
                                offset: rel,
                            })?
                        }
                        None => 0,
                    };
                    self.insns[pj.insn_idx].jt = jt_off;
                    self.insns[pj.insn_idx].jf = jf_off;
                }
                JumpKind::Unconditional { target } => {
                    let rel = self.resolve_forward_offset(pj.insn_idx, target)?;
                    let k_off =
                        u32::try_from(rel).map_err(|_| BpfError::UnconditionalJumpOverflow {
                            from: pj.insn_idx,
                            offset: rel,
                        })?;
                    self.insns[pj.insn_idx].k = k_off;
                }
            }
        }

        validate_program(&self.insns)?;
        Ok(self.insns)
    }
}

/// Validates a raw cBPF program slice for length, jump bounds, and `BPF_RET` termination.
pub fn validate_program(insns: &[libc::sock_filter]) -> Result<(), BpfError> {
    if insns.is_empty() {
        return Err(BpfError::EmptyProgram);
    }
    if insns.len() > BPF_MAXINSNS {
        return Err(BpfError::TooManyInstructions {
            count: insns.len(),
            max: BPF_MAXINSNS,
        });
    }

    let len = insns.len();
    for (idx, insn) in insns.iter().enumerate() {
        let class = (insn.code & 0x07) as u32;
        if class == libc::BPF_JMP {
            let op = insn.code & 0xf0;
            if op == BPF_JA {
                if insn.jt != 0 || insn.jf != 0 {
                    return Err(BpfError::MalformedInstruction {
                        index: idx,
                        reason: "BPF_JA must have jt=0 and jf=0",
                    });
                }
                let target = idx
                    .checked_add(1)
                    .and_then(|next| next.checked_add(insn.k as usize))
                    .ok_or(BpfError::JumpOutOfBounds {
                        from: idx,
                        to: usize::MAX,
                        len,
                    })?;
                if target >= len {
                    return Err(BpfError::JumpOutOfBounds {
                        from: idx,
                        to: target,
                        len,
                    });
                }
            } else {
                match op {
                    op_val
                        if op_val == libc::BPF_JEQ as u16
                            || op_val == BPF_JGT
                            || op_val == BPF_JGE
                            || op_val == libc::BPF_JSET as u16 => {}
                    _ => {
                        return Err(BpfError::MalformedInstruction {
                            index: idx,
                            reason: "Unsupported BPF_JMP opcode",
                        });
                    }
                }
                let t_target = idx + 1 + insn.jt as usize;
                let f_target = idx + 1 + insn.jf as usize;
                if t_target >= len {
                    return Err(BpfError::JumpOutOfBounds {
                        from: idx,
                        to: t_target,
                        len,
                    });
                }
                if f_target >= len {
                    return Err(BpfError::JumpOutOfBounds {
                        from: idx,
                        to: f_target,
                        len,
                    });
                }
            }
        }
    }

    let last = insns.last().ok_or(BpfError::EmptyProgram)?;
    if (last.code & 0x07) as u32 != libc::BPF_RET {
        return Err(BpfError::MissingFinalReturn);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_conditional_and_unconditional_jumps() {
        let mut b = BpfBuilder::new();
        let l_hit = b.new_label();
        let l_miss = b.new_label();
        let l_done = b.new_label();

        b.ld_abs_w(0).unwrap();
        b.jump_if(libc::BPF_JEQ as u16, 42, Some(l_hit), Some(l_miss))
            .unwrap();

        b.bind_label(l_hit).unwrap();
        b.ret_k(libc::SECCOMP_RET_ALLOW).unwrap();

        b.bind_label(l_miss).unwrap();
        b.jump_to(l_done).unwrap();
        b.stmt((libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16, 4)
            .unwrap();

        b.bind_label(l_done).unwrap();
        b.ret_k(libc::SECCOMP_RET_KILL_PROCESS).unwrap();

        let prog = b.build().unwrap();
        assert_eq!(prog.len(), 6);
        assert_eq!(prog[1].jt, 0);
        assert_eq!(prog[1].jf, 1);
        assert_eq!(prog[3].k, 1); // skips 1 instruction before l_done
    }

    #[test]
    fn test_empty_program_rejected() {
        let b = BpfBuilder::new();
        assert_eq!(b.build().unwrap_err(), BpfError::EmptyProgram);
        assert_eq!(validate_program(&[]).unwrap_err(), BpfError::EmptyProgram);
    }

    #[test]
    fn test_missing_final_return_rejected() {
        let mut b = BpfBuilder::new();
        b.ld_abs_w(0).unwrap();
        assert_eq!(b.build().unwrap_err(), BpfError::MissingFinalReturn);
    }

    #[test]
    fn test_duplicate_label_rejected() {
        let mut b = BpfBuilder::new();
        let lbl = b.new_label();
        b.bind_label(lbl).unwrap();
        assert_eq!(
            b.bind_label(lbl).unwrap_err(),
            BpfError::DuplicateLabel(lbl.0)
        );
    }

    #[test]
    fn test_unresolved_label_rejected() {
        let mut b = BpfBuilder::new();
        let lbl = b.new_label();
        b.ld_abs_w(0).unwrap();
        b.jump_if(libc::BPF_JEQ as u16, 1, Some(lbl), None).unwrap();
        b.ret_k(libc::SECCOMP_RET_ALLOW).unwrap();
        assert_eq!(b.build().unwrap_err(), BpfError::UnresolvedLabel(lbl.0));
    }

    #[test]
    fn test_backward_and_self_jumps_rejected() {
        let mut b = BpfBuilder::new();
        let start = b.new_label();
        b.bind_label(start).unwrap();
        b.ld_abs_w(0).unwrap();
        b.jump_to(start).unwrap();
        b.ret_k(libc::SECCOMP_RET_ALLOW).unwrap();
        assert!(matches!(
            b.build().unwrap_err(),
            BpfError::BackwardJump { from: 1, to: 0, .. }
        ));

        // Self-referential jump (target_pc == jump_idx)
        let mut b2 = BpfBuilder::new();
        let self_lbl = b2.new_label();
        b2.bind_label(self_lbl).unwrap();
        b2.jump_if(libc::BPF_JEQ as u16, 0, Some(self_lbl), None)
            .unwrap();
        b2.ret_k(libc::SECCOMP_RET_ALLOW).unwrap();
        assert!(matches!(
            b2.build().unwrap_err(),
            BpfError::BackwardJump { from: 0, to: 0, .. }
        ));
    }

    #[test]
    fn test_conditional_8bit_jump_boundary_and_overflow_vs_32bit_ja() {
        // Exact boundary: 255 skipped statements -> jt = 255 succeeds
        let mut b_ok = BpfBuilder::new();
        let target_ok = b_ok.new_label();
        b_ok.jump_if(libc::BPF_JEQ as u16, 1, Some(target_ok), None)
            .unwrap();
        for _ in 0..255 {
            b_ok.ld_abs_w(0).unwrap();
        }
        b_ok.bind_label(target_ok).unwrap();
        b_ok.ret_k(libc::SECCOMP_RET_ALLOW).unwrap();
        let prog_ok = b_ok.build().unwrap();
        assert_eq!(prog_ok[0].jt, 255);

        // One past 8-bit limit: 256 skipped statements -> ConditionalJumpOverflow (never truncated!)
        let mut b_overflow = BpfBuilder::new();
        let target_ov = b_overflow.new_label();
        b_overflow
            .jump_if(libc::BPF_JEQ as u16, 1, Some(target_ov), None)
            .unwrap();
        for _ in 0..256 {
            b_overflow.ld_abs_w(0).unwrap();
        }
        b_overflow.bind_label(target_ov).unwrap();
        b_overflow.ret_k(libc::SECCOMP_RET_ALLOW).unwrap();
        assert_eq!(
            b_overflow.build().unwrap_err(),
            BpfError::ConditionalJumpOverflow {
                from: 0,
                offset: 256
            }
        );

        // Unconditional BPF_JA handles > 255 offset using 32-bit k field cleanly
        let mut b_long_ja = BpfBuilder::new();
        let target_ja = b_long_ja.new_label();
        b_long_ja.jump_to(target_ja).unwrap();
        for _ in 0..400 {
            b_long_ja.ld_abs_w(0).unwrap();
        }
        b_long_ja.bind_label(target_ja).unwrap();
        b_long_ja.ret_k(libc::SECCOMP_RET_ALLOW).unwrap();
        let prog_ja = b_long_ja.build().unwrap();
        assert_eq!(prog_ja[0].k, 400);
    }

    #[test]
    fn test_out_of_bounds_label_and_raw_jump_rejected() {
        // Label bound at end with no following instruction
        let mut b = BpfBuilder::new();
        let trailing = b.new_label();
        b.ret_k(libc::SECCOMP_RET_ALLOW).unwrap();
        b.bind_label(trailing).unwrap();
        assert!(matches!(
            b.build().unwrap_err(),
            BpfError::JumpOutOfBounds { .. }
        ));

        // Raw out-of-bounds BPF_JA and conditional jump
        let raw_bad_ja = [
            libc::sock_filter {
                code: (libc::BPF_JMP as u16) | BPF_JA,
                jt: 0,
                jf: 0,
                k: 5,
            },
            libc::sock_filter {
                code: (libc::BPF_RET | libc::BPF_K) as u16,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_ALLOW,
            },
        ];
        assert!(matches!(
            validate_program(&raw_bad_ja).unwrap_err(),
            BpfError::JumpOutOfBounds {
                from: 0,
                to: 6,
                len: 2
            }
        ));

        let raw_bad_cond = [
            libc::sock_filter {
                code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
                jt: 2,
                jf: 0,
                k: 0,
            },
            libc::sock_filter {
                code: (libc::BPF_RET | libc::BPF_K) as u16,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_ALLOW,
            },
        ];
        assert!(matches!(
            validate_program(&raw_bad_cond).unwrap_err(),
            BpfError::JumpOutOfBounds {
                from: 0,
                to: 3,
                len: 2
            }
        ));
    }

    #[test]
    fn test_instruction_limit_enforced() {
        let mut b = BpfBuilder::new();
        for _ in 0..(BPF_MAXINSNS - 1) {
            b.ld_abs_w(0).unwrap();
        }
        b.ret_k(libc::SECCOMP_RET_ALLOW).unwrap();
        let exact = b.build().unwrap();
        assert_eq!(exact.len(), BPF_MAXINSNS);

        let mut b_over = BpfBuilder::new();
        for _ in 0..BPF_MAXINSNS {
            b_over.ld_abs_w(0).unwrap();
        }
        assert_eq!(
            b_over.ret_k(libc::SECCOMP_RET_ALLOW).unwrap_err(),
            BpfError::TooManyInstructions {
                count: BPF_MAXINSNS + 1,
                max: BPF_MAXINSNS
            }
        );

        let raw_over = vec![
            libc::sock_filter {
                code: (libc::BPF_RET | libc::BPF_K) as u16,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_ALLOW,
            };
            BPF_MAXINSNS + 1
        ];
        assert_eq!(
            validate_program(&raw_over).unwrap_err(),
            BpfError::TooManyInstructions {
                count: BPF_MAXINSNS + 1,
                max: BPF_MAXINSNS
            }
        );
    }
}
