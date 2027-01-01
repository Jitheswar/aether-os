use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::SandboxError;

/// Linux `AUDIT_ARCH_X86_64` (`EM_X86_64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
/// Linux x32 ABI syscall bit; any `nr >= X32_SYSCALL_BIT` is rejected with `KILL_PROCESS`.
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
/// `SECCOMP_RET_ERRNO | EPERM` (`0x0005_0000 | 1`).
pub const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001;
pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

pub const BPF_LD_W_ABS: u16 = 0x20;
pub const BPF_JMP_JEQ_K: u16 = 0x15;
pub const BPF_JMP_JGE_K: u16 = 0x35;
pub const BPF_RET_K: u16 = 0x06;
pub const BPF_ALU_AND_K: u16 = 0x54;

/// `offsetof(struct seccomp_data, nr)`.
pub const OFFSET_NR: u32 = 0;
/// `offsetof(struct seccomp_data, arch)`.
pub const OFFSET_ARCH: u32 = 4;
/// `offsetof(struct seccomp_data, args[0])`, low 32 bits on little-endian x86_64.
pub const OFFSET_ARGS0_LO: u32 = 16;
/// Byte offset of the low 32 bits of `seccomp_data.args[1]` (little-endian x86_64).
pub const OFFSET_ARGS1_LO: u32 = 24;

/// Linux x86_64 `__NR_socket`.
pub const SYS_SOCKET: u32 = 41;
/// Linux x86_64 `__NR_socketpair`.
pub const SYS_SOCKETPAIR: u32 = 53;
/// Linux `AF_UNIX` address family.
pub const AF_UNIX: u32 = 1;
/// `SOCK_STREAM` socket type.
pub const SOCK_STREAM: u32 = 1;
/// The bits of a socket's `type` that the kernel reads as its type. The rest are flags.
pub const SOCK_TYPE_MASK: u32 = 0xF;

/// Single classic BPF instruction (`struct sock_filter`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

impl SockFilter {
    pub const fn new(code: u16, jt: u8, jf: u8, k: u32) -> Self {
        Self { code, jt, jf, k }
    }
}

/// 45 verified Linux x86_64 `__NR_*` syscalls denied with `SECCOMP_RET_ERRNO | EPERM`.
pub const DENIED_SYSCALLS: [u32; 45] = [
    101, // ptrace
    103, // syslog
    134, // uselib
    135, // personality
    154, // modify_ldt
    155, // pivot_root
    161, // chroot
    163, // acct
    165, // mount
    166, // umount2
    167, // swapon
    168, // swapoff
    169, // reboot
    172, // iopl
    173, // ioperm
    175, // init_module
    176, // delete_module
    179, // quotactl
    246, // kexec_load
    248, // add_key
    249, // request_key
    250, // keyctl
    272, // unshare
    298, // perf_event_open
    303, // name_to_handle_at
    304, // open_by_handle_at
    308, // setns
    310, // process_vm_readv
    311, // process_vm_writev
    312, // kcmp
    313, // finit_module
    320, // kexec_file_load
    321, // bpf
    323, // userfaultfd
    425, // io_uring_setup
    426, // io_uring_enter
    427, // io_uring_register
    428, // open_tree
    429, // move_mount
    430, // fsopen
    431, // fsconfig
    432, // fsmount
    433, // fspick
    438, // pidfd_getfd
    442, // mount_setattr
];

/// Controls whether the x86_64 cBPF seccomp filter is attached to `bwrap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SeccompMode {
    #[default]
    Required,
    Disabled,
}

/// Builds the 53-instruction x86_64 cBPF seccomp program:
/// - Kills any non-x86_64 architecture (`AUDIT_ARCH_X86_64`) with `SECCOMP_RET_KILL_PROCESS`.
/// - Kills any x32 ABI / high-bit syscall (`nr >= 0x4000_0000`) with `SECCOMP_RET_KILL_PROCESS`.
/// - Denies the 45 syscalls in `DENIED_SYSCALLS` with `SECCOMP_RET_ERRNO | EPERM`.
/// - Allows all remaining syscalls (including `openat2`).
pub fn build_seccomp_filter() -> Result<Vec<SockFilter>, SandboxError> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err(SandboxError::KernelUnsupported(
            "seccomp cBPF filter is only supported on linux/x86_64".to_string(),
        ));
    }

    let n = DENIED_SYSCALLS.len();
    let mut filter = Vec::with_capacity(6 + n + 2);

    // [0]: load seccomp_data.arch
    filter.push(SockFilter::new(BPF_LD_W_ABS, 0, 0, OFFSET_ARCH));
    // [1]: if arch == AUDIT_ARCH_X86_64 -> [3], else -> [2]
    filter.push(SockFilter::new(BPF_JMP_JEQ_K, 1, 0, AUDIT_ARCH_X86_64));
    // [2]: kill non-x86_64 / i386 compat ABI
    filter.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS));
    // [3]: load seccomp_data.nr
    filter.push(SockFilter::new(BPF_LD_W_ABS, 0, 0, OFFSET_NR));
    // [4]: if nr >= X32_SYSCALL_BIT -> [5], else -> [6]
    filter.push(SockFilter::new(BPF_JMP_JGE_K, 0, 1, X32_SYSCALL_BIT));
    // [5]: kill x32 ABI / high-bit syscalls
    filter.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS));

    // [6 + i]: if nr == DENIED_SYSCALLS[i] -> [52] (EPERM), else -> [6 + i + 1]
    for (i, &nr) in DENIED_SYSCALLS.iter().enumerate() {
        let jt = (n - i) as u8;
        filter.push(SockFilter::new(BPF_JMP_JEQ_K, jt, 0, nr));
    }

    // [51]: default allow
    filter.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW));
    // [52]: errno EPERM
    filter.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM));

    debug_assert_eq!(filter.len(), 53);
    Ok(filter)
}

/// Builds the 60-instruction (480-byte) x86_64 cBPF seccomp program for CLI
/// inference sandboxes (`--share-net`):
/// - Kills any non-x86_64 architecture (`AUDIT_ARCH_X86_64`) with `SECCOMP_RET_KILL_PROCESS`.
/// - Kills any x32 ABI / high-bit syscall (`nr >= 0x4000_0000`) with `SECCOMP_RET_KILL_PROCESS`.
/// - Denies the 45 syscalls in `DENIED_SYSCALLS` (including `io_uring_*` 425/426/427)
///   with `SECCOMP_RET_ERRNO | EPERM`.
/// - Denies `socket(AF_UNIX, ...)` and `socketpair(AF_UNIX, ...)` with
///   `SECCOMP_RET_ERRNO | EPERM` by inspecting the low 32 bits of `args[0]`
///   (`int domain`, preventing `0x1_0000_0001` high-bit bypasses).
/// - Except `socketpair(AF_UNIX, SOCK_STREAM, ...)`, without which `codex` can't start. Both of
///   its ends stay connected to each other for as long as they live, so unlike a datagram pair
///   it can't be pointed at a socket on the host.
/// - Allows all remaining syscalls.
pub fn build_cli_seccomp_bpf() -> Result<Vec<SockFilter>, SandboxError> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err(SandboxError::KernelUnsupported(
            "seccomp cBPF filter is only supported on linux/x86_64".to_string(),
        ));
    }

    let n = DENIED_SYSCALLS.len();
    let base = 6 + n;
    let allow_pc = base + 7;
    let eperm_pc = base + 8;
    assert!(
        eperm_pc - 7 <= u8::MAX as usize,
        "DENIED_SYSCALLS jump offset exceeds u8"
    );

    let mut filter = Vec::with_capacity(eperm_pc + 1);

    // [0]: load seccomp_data.arch
    filter.push(SockFilter::new(BPF_LD_W_ABS, 0, 0, OFFSET_ARCH));
    // [1]: if arch == AUDIT_ARCH_X86_64 -> [3], else -> [2]
    filter.push(SockFilter::new(BPF_JMP_JEQ_K, 1, 0, AUDIT_ARCH_X86_64));
    // [2]: kill non-x86_64 / i386 compat ABI
    filter.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS));
    // [3]: load seccomp_data.nr
    filter.push(SockFilter::new(BPF_LD_W_ABS, 0, 0, OFFSET_NR));
    // [4]: if nr >= X32_SYSCALL_BIT -> [5], else -> [6]
    filter.push(SockFilter::new(BPF_JMP_JGE_K, 0, 1, X32_SYSCALL_BIT));
    // [5]: kill x32 ABI / high-bit syscalls
    filter.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS));

    // [6 + i]: if nr == DENIED_SYSCALLS[i] -> [eperm_pc], else -> [6 + i + 1]
    for (i, &nr) in DENIED_SYSCALLS.iter().enumerate() {
        let jt = (eperm_pc - (6 + i + 1)) as u8;
        filter.push(SockFilter::new(BPF_JMP_JEQ_K, jt, 0, nr));
    }

    // [base + 0]: if nr == SYS_SOCKET -> [base + 5], else -> [base + 1]
    filter.push(SockFilter::new(BPF_JMP_JEQ_K, 4, 0, SYS_SOCKET));
    // [base + 1]: if nr == SYS_SOCKETPAIR -> [base + 2], else -> [allow_pc]
    filter.push(SockFilter::new(BPF_JMP_JEQ_K, 0, 5, SYS_SOCKETPAIR));
    // [base + 2]: load low 32 bits of seccomp_data.args[1] (int type)
    filter.push(SockFilter::new(BPF_LD_W_ABS, 0, 0, OFFSET_ARGS1_LO));
    // [base + 3]: drop SOCK_CLOEXEC and SOCK_NONBLOCK
    filter.push(SockFilter::new(BPF_ALU_AND_K, 0, 0, SOCK_TYPE_MASK));
    // [base + 4]: if type == SOCK_STREAM -> [allow_pc], else -> [base + 5]
    filter.push(SockFilter::new(BPF_JMP_JEQ_K, 2, 0, SOCK_STREAM));
    // [base + 5]: load low 32 bits of seccomp_data.args[0] (int domain)
    filter.push(SockFilter::new(BPF_LD_W_ABS, 0, 0, OFFSET_ARGS0_LO));
    // [base + 6]: if domain == AF_UNIX -> [eperm_pc], else -> [allow_pc]
    filter.push(SockFilter::new(BPF_JMP_JEQ_K, 1, 0, AF_UNIX));
    // [allow_pc]: default allow
    filter.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW));
    // [eperm_pc]: errno EPERM
    filter.push(SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM));

    debug_assert_eq!(filter.len(), 60);
    debug_assert_eq!(filter.len(), allow_pc + 2);
    Ok(filter)
}

/// Serializes `SockFilter` instructions into little-endian bytes for `bwrap --seccomp`.
pub fn encode_filter_bytes(filters: &[SockFilter]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(std::mem::size_of_val(filters));
    for insn in filters {
        bytes.extend_from_slice(&insn.code.to_le_bytes());
        bytes.push(insn.jt);
        bytes.push(insn.jf);
        bytes.extend_from_slice(&insn.k.to_le_bytes());
    }
    bytes
}

fn write_all_fd(fd: RawFd, data: &[u8]) -> Result<(), SandboxError> {
    let mut offset = 0usize;
    while offset < data.len() {
        let n = unsafe {
            libc::write(
                fd,
                data[offset..].as_ptr() as *const libc::c_void,
                data.len() - offset,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(SandboxError::Io(format!("write seccomp pipe: {err}")));
        }
        offset += n as usize;
    }
    Ok(())
}

fn create_seccomp_pipe_from(filters: &[SockFilter]) -> Result<OwnedFd, SandboxError> {
    let bytes = encode_filter_bytes(filters);

    let mut fds = [0 as RawFd; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        let err = std::io::Error::last_os_error();
        return Err(SandboxError::Io(format!("pipe2 for seccomp: {err}")));
    }
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

    write_all_fd(write_fd.as_raw_fd(), &bytes)?;
    drop(write_fd);
    Ok(read_fd)
}

/// Creates an `O_CLOEXEC` pipe pre-populated with the 424-byte x86_64 cBPF filter,
/// closes the write end, and returns the read end as an `OwnedFd`.
///
/// The caller must clear `FD_CLOEXEC` on this FD inside `pre_exec` (never hardcoding
/// `dup2(fd, 3)`) and pass its numeric value to `bwrap --seccomp <fd>`.
pub fn create_seccomp_pipe() -> Result<OwnedFd, SandboxError> {
    let filters = build_seccomp_filter()?;
    create_seccomp_pipe_from(&filters)
}

/// Creates an `O_CLOEXEC` pipe pre-populated with the 480-byte CLI x86_64 cBPF
/// filter (see [`build_cli_seccomp_bpf`]), closes the write end, and returns the
/// read end as an `OwnedFd`.
///
/// The caller must clear `FD_CLOEXEC` on this FD inside `pre_exec` and pass its
/// numeric value to `bwrap --seccomp <fd>`.
pub fn create_cli_seccomp_pipe() -> Result<OwnedFd, SandboxError> {
    let filters = build_cli_seccomp_bpf()?;
    create_seccomp_pipe_from(&filters)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pure-Rust interpreter for the subset of cBPF emitted by `build_seccomp_filter`
    /// and `build_cli_seccomp_bpf`.
    fn eval_filter(insns: &[SockFilter], arch: u32, nr: u32, args0: u64) -> u32 {
        eval_filter_args(insns, arch, nr, [args0, 0])
    }

    fn eval_filter_args(insns: &[SockFilter], arch: u32, nr: u32, args: [u64; 2]) -> u32 {
        let mut pc = 0usize;
        let mut acc = 0u32;
        for _ in 0..=insns.len() {
            let insn = insns[pc];
            match insn.code {
                BPF_LD_W_ABS => {
                    acc = match insn.k {
                        OFFSET_NR => nr,
                        OFFSET_ARCH => arch,
                        OFFSET_ARGS0_LO => args[0] as u32,
                        OFFSET_ARGS1_LO => args[1] as u32,
                        other => panic!("unexpected offset {other}"),
                    };
                    pc += 1;
                }
                BPF_JMP_JEQ_K => {
                    pc += 1 + if acc == insn.k { insn.jt } else { insn.jf } as usize;
                }
                BPF_JMP_JGE_K => {
                    pc += 1 + if acc >= insn.k { insn.jt } else { insn.jf } as usize;
                }
                BPF_ALU_AND_K => {
                    acc &= insn.k;
                    pc += 1;
                }
                BPF_RET_K => return insn.k,
                other => panic!("unexpected opcode {other:#x}"),
            }
        }
        panic!("filter did not terminate");
    }

    #[test]
    fn filter_layout_and_byte_size_exact() {
        let filter = build_seccomp_filter().unwrap();
        assert_eq!(filter.len(), 53);
        let bytes = encode_filter_bytes(&filter);
        assert_eq!(bytes.len(), 424);
        assert_eq!(filter[0], SockFilter::new(BPF_LD_W_ABS, 0, 0, OFFSET_ARCH));
        assert_eq!(
            filter[1],
            SockFilter::new(BPF_JMP_JEQ_K, 1, 0, AUDIT_ARCH_X86_64)
        );
        assert_eq!(
            filter[2],
            SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS)
        );
        assert_eq!(filter[3], SockFilter::new(BPF_LD_W_ABS, 0, 0, OFFSET_NR));
        assert_eq!(
            filter[4],
            SockFilter::new(BPF_JMP_JGE_K, 0, 1, X32_SYSCALL_BIT)
        );
        assert_eq!(
            filter[5],
            SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS)
        );
        assert_eq!(
            filter[51],
            SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW)
        );
        assert_eq!(
            filter[52],
            SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM)
        );
    }

    #[test]
    fn filter_decisions_match_spec() {
        let filter = build_seccomp_filter().unwrap();

        // Non-x86_64 (e.g., i386 = 0x4000_0003) killed.
        assert_eq!(
            eval_filter(&filter, 0x4000_0003, 0, 0),
            SECCOMP_RET_KILL_PROCESS
        );
        // x32 ABI syscall numbers killed even with AUDIT_ARCH_X86_64.
        assert_eq!(
            eval_filter(&filter, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT, 0),
            SECCOMP_RET_KILL_PROCESS
        );
        assert_eq!(
            eval_filter(&filter, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | 59, 0),
            SECCOMP_RET_KILL_PROCESS
        );
        // Every denied syscall returns EPERM.
        for &nr in &DENIED_SYSCALLS {
            assert_eq!(
                eval_filter(&filter, AUDIT_ARCH_X86_64, nr, 0),
                SECCOMP_RET_ERRNO_EPERM,
                "syscall {nr} must return EPERM"
            );
        }
        // Normal syscalls (read=0, write=1, openat=257, openat2=437) allowed.
        for nr in [0, 1, 257, 437] {
            assert_eq!(
                eval_filter(&filter, AUDIT_ARCH_X86_64, nr, 0),
                SECCOMP_RET_ALLOW,
                "syscall {nr} must be allowed"
            );
        }
    }

    #[test]
    fn cli_filter_layout_and_byte_size_exact() {
        let filter = build_cli_seccomp_bpf().unwrap();
        assert_eq!(filter.len(), 60);
        let bytes = encode_filter_bytes(&filter);
        assert_eq!(bytes.len(), 480);
        assert_eq!(filter[0], SockFilter::new(BPF_LD_W_ABS, 0, 0, OFFSET_ARCH));
        assert_eq!(
            filter[1],
            SockFilter::new(BPF_JMP_JEQ_K, 1, 0, AUDIT_ARCH_X86_64)
        );
        assert_eq!(
            filter[2],
            SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS)
        );
        assert_eq!(filter[3], SockFilter::new(BPF_LD_W_ABS, 0, 0, OFFSET_NR));
        assert_eq!(
            filter[4],
            SockFilter::new(BPF_JMP_JGE_K, 0, 1, X32_SYSCALL_BIT)
        );
        assert_eq!(
            filter[5],
            SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS)
        );
        let base = 6 + DENIED_SYSCALLS.len();
        assert_eq!(base, 51);
        for (i, &nr) in DENIED_SYSCALLS.iter().enumerate() {
            let expected_jt = (59 - (6 + i + 1)) as u8;
            assert_eq!(
                filter[6 + i],
                SockFilter::new(BPF_JMP_JEQ_K, expected_jt, 0, nr)
            );
        }
        assert_eq!(
            filter[base..],
            [
                SockFilter::new(BPF_JMP_JEQ_K, 4, 0, SYS_SOCKET),
                SockFilter::new(BPF_JMP_JEQ_K, 0, 5, SYS_SOCKETPAIR),
                SockFilter::new(BPF_LD_W_ABS, 0, 0, OFFSET_ARGS1_LO),
                SockFilter::new(BPF_ALU_AND_K, 0, 0, SOCK_TYPE_MASK),
                SockFilter::new(BPF_JMP_JEQ_K, 2, 0, SOCK_STREAM),
                SockFilter::new(BPF_LD_W_ABS, 0, 0, OFFSET_ARGS0_LO),
                SockFilter::new(BPF_JMP_JEQ_K, 1, 0, AF_UNIX),
                SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
                SockFilter::new(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM),
            ]
        );
    }

    #[test]
    fn cli_filter_decisions_match_spec() {
        let filter = build_cli_seccomp_bpf().unwrap();

        // Non-x86_64 and x32 killed.
        assert_eq!(
            eval_filter(&filter, 0x4000_0003, 0, 0),
            SECCOMP_RET_KILL_PROCESS
        );
        assert_eq!(
            eval_filter(&filter, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT, 0),
            SECCOMP_RET_KILL_PROCESS
        );
        assert_eq!(
            eval_filter(&filter, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | SYS_SOCKET, 2),
            SECCOMP_RET_KILL_PROCESS
        );

        // Explicitly confirm io_uring syscalls are in DENIED_SYSCALLS.
        for io_uring_nr in [425u32, 426, 427] {
            assert!(
                DENIED_SYSCALLS.contains(&io_uring_nr),
                "io_uring syscall {io_uring_nr} must be denied"
            );
        }

        // Every denied syscall returns EPERM.
        for &nr in &DENIED_SYSCALLS {
            assert_eq!(
                eval_filter(&filter, AUDIT_ARCH_X86_64, nr, 0),
                SECCOMP_RET_ERRNO_EPERM,
                "syscall {nr} must return EPERM"
            );
        }

        // socket(AF_UNIX, ...) and high-bit bypass return EPERM.
        assert_eq!(
            eval_filter(&filter, AUDIT_ARCH_X86_64, SYS_SOCKET, AF_UNIX as u64),
            SECCOMP_RET_ERRNO_EPERM
        );
        assert_eq!(
            eval_filter(
                &filter,
                AUDIT_ARCH_X86_64,
                SYS_SOCKET,
                0x1_0000_0000 | AF_UNIX as u64
            ),
            SECCOMP_RET_ERRNO_EPERM
        );

        // socketpair(AF_UNIX, ...) and high-bit bypass return EPERM.
        assert_eq!(
            eval_filter(&filter, AUDIT_ARCH_X86_64, SYS_SOCKETPAIR, AF_UNIX as u64),
            SECCOMP_RET_ERRNO_EPERM
        );
        assert_eq!(
            eval_filter(
                &filter,
                AUDIT_ARCH_X86_64,
                SYS_SOCKETPAIR,
                0x1_0000_0000 | AF_UNIX as u64
            ),
            SECCOMP_RET_ERRNO_EPERM
        );

        // Of the socketpair types, only SOCK_STREAM is allowed, with or without flags.
        let cloexec = libc::SOCK_CLOEXEC as u64;
        let nonblock = libc::SOCK_NONBLOCK as u64;
        for flags in [0, cloexec, nonblock, cloexec | nonblock, 0x1_0000_0000] {
            for (kind, verdict) in [
                (libc::SOCK_STREAM, SECCOMP_RET_ALLOW),
                (libc::SOCK_DGRAM, SECCOMP_RET_ERRNO_EPERM),
                (libc::SOCK_RAW, SECCOMP_RET_ERRNO_EPERM),
                (libc::SOCK_SEQPACKET, SECCOMP_RET_ERRNO_EPERM),
            ] {
                let args = [AF_UNIX as u64, kind as u64 | flags];
                assert_eq!(
                    eval_filter_args(&filter, AUDIT_ARCH_X86_64, SYS_SOCKETPAIR, args),
                    verdict,
                    "socketpair type {kind} with flags {flags:#x}"
                );
                assert_eq!(
                    eval_filter_args(&filter, AUDIT_ARCH_X86_64, SYS_SOCKET, args),
                    SECCOMP_RET_ERRNO_EPERM,
                    "socket type {kind} with flags {flags:#x}"
                );
            }
        }

        // socket(AF_INET=2), socket(AF_INET6=10), socketpair(AF_INET=2), connect(42) allowed.
        assert_eq!(
            eval_filter(&filter, AUDIT_ARCH_X86_64, SYS_SOCKET, 2),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_filter(&filter, AUDIT_ARCH_X86_64, SYS_SOCKET, 10),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_filter(&filter, AUDIT_ARCH_X86_64, SYS_SOCKETPAIR, 2),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_filter(&filter, AUDIT_ARCH_X86_64, 42, 0),
            SECCOMP_RET_ALLOW
        );
    }

    #[test]
    fn cli_pipe_contains_exact_encoded_filter_and_is_cloexec() {
        let fd = create_cli_seccomp_pipe().unwrap();
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags, -1);
        assert_ne!(
            flags & libc::FD_CLOEXEC,
            0,
            "pipe must start with FD_CLOEXEC"
        );

        let mut buf = [0u8; 512];
        let mut total = 0usize;
        loop {
            let n = unsafe {
                libc::read(
                    fd.as_raw_fd(),
                    buf[total..].as_mut_ptr() as *mut libc::c_void,
                    buf.len() - total,
                )
            };
            assert!(n >= 0);
            if n == 0 {
                break;
            }
            total += n as usize;
        }
        assert_eq!(total, 480);
        let expected = encode_filter_bytes(&build_cli_seccomp_bpf().unwrap());
        assert_eq!(&buf[..total], expected.as_slice());
    }

    #[test]
    fn pipe_contains_exact_encoded_filter_and_is_cloexec() {
        let fd = create_seccomp_pipe().unwrap();
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags, -1);
        assert_ne!(
            flags & libc::FD_CLOEXEC,
            0,
            "pipe must start with FD_CLOEXEC"
        );

        let mut buf = [0u8; 512];
        let mut total = 0usize;
        loop {
            let n = unsafe {
                libc::read(
                    fd.as_raw_fd(),
                    buf[total..].as_mut_ptr() as *mut libc::c_void,
                    buf.len() - total,
                )
            };
            assert!(n >= 0);
            if n == 0 {
                break;
            }
            total += n as usize;
        }
        assert_eq!(total, 424);
        let expected = encode_filter_bytes(&build_seccomp_filter().unwrap());
        assert_eq!(&buf[..total], expected.as_slice());
    }
}
