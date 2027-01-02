//! Signal parsing, and signal and wait calls that support real-time signals

use std::convert::TryFrom;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;

use nix::errno::Errno;
use nix::sys::signal::{SigSet, Signal as NixSignal};
use nix::sys::wait::WaitPidFlag;
use nix::unistd::Pid;

/// POSIX Signal
#[derive(Debug)]
pub struct Signal(NixSignal);

#[derive(Debug, thiserror::Error)]
pub enum SignalError<T> {
    #[error("invalid signal: {0}")]
    InvalidSignal(T),
}

impl TryFrom<&str> for Signal {
    type Error = SignalError<String>;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        use NixSignal::*;

        Ok(Signal(match s.to_ascii_uppercase().as_str() {
            "1" | "HUP" | "SIGHUP" => SIGHUP,
            "2" | "INT" | "SIGINT" => SIGINT,
            "3" | "QUIT" | "SIGQUIT" => SIGQUIT,
            "4" | "ILL" | "SIGILL" => SIGILL,
            "5" | "BUS" | "SIGBUS" => SIGBUS,
            "6" | "ABRT" | "IOT" | "SIGABRT" | "SIGIOT" => SIGABRT,
            "7" | "TRAP" | "SIGTRAP" => SIGTRAP,
            "8" | "FPE" | "SIGFPE" => SIGFPE,
            "9" | "KILL" | "SIGKILL" => SIGKILL,
            "10" | "USR1" | "SIGUSR1" => SIGUSR1,
            "11" | "SEGV" | "SIGSEGV" => SIGSEGV,
            "12" | "USR2" | "SIGUSR2" => SIGUSR2,
            "13" | "PIPE" | "SIGPIPE" => SIGPIPE,
            "14" | "ALRM" | "SIGALRM" => SIGALRM,
            "15" | "TERM" | "SIGTERM" => SIGTERM,
            "16" | "STKFLT" | "SIGSTKFLT" => SIGSTKFLT,
            "17" | "CHLD" | "SIGCHLD" => SIGCHLD,
            "18" | "CONT" | "SIGCONT" => SIGCONT,
            "19" | "STOP" | "SIGSTOP" => SIGSTOP,
            "20" | "TSTP" | "SIGTSTP" => SIGTSTP,
            "21" | "TTIN" | "SIGTTIN" => SIGTTIN,
            "22" | "TTOU" | "SIGTTOU" => SIGTTOU,
            "23" | "URG" | "SIGURG" => SIGURG,
            "24" | "XCPU" | "SIGXCPU" => SIGXCPU,
            "25" | "XFSZ" | "SIGXFSZ" => SIGXFSZ,
            "26" | "VTALRM" | "SIGVTALRM" => SIGVTALRM,
            "27" | "PROF" | "SIGPROF" => SIGPROF,
            "28" | "WINCH" | "SIGWINCH" => SIGWINCH,
            "29" | "IO" | "SIGIO" => SIGIO,
            "30" | "PWR" | "SIGPWR" => SIGPWR,
            "31" | "SYS" | "SIGSYS" => SIGSYS,
            _ => return Err(SignalError::InvalidSignal(s.to_string())),
        }))
    }
}

impl TryFrom<i32> for Signal {
    type Error = SignalError<i32>;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        NixSignal::try_from(value)
            .map_err(|_| SignalError::InvalidSignal(value))
            .map(Signal)
    }
}

impl From<NixSignal> for Signal {
    fn from(s: NixSignal) -> Self {
        Signal(s)
    }
}

impl Signal {
    pub(crate) fn into_raw(self) -> NixSignal {
        self.0
    }
}

/// Waits for a signal in `signal_set` and returns its number.
///
/// Unlike `SigSet::wait`, this supports real-time signals.
pub fn wait_signal(signal_set: &SigSet) -> nix::Result<i32> {
    let mut signal = 0;
    // SAFETY: both pointers come from live references, `SigSet` always holds an
    // initialized `sigset_t`, and `sigwait` does not keep either pointer.
    let ret = unsafe { libc::sigwait(signal_set.as_ref(), &mut signal) };
    // On failure, glibc returns the error number, and musl returns -1 and sets errno.
    match ret {
        0 => Ok(signal),
        -1 => Err(Errno::last()),
        err => Err(Errno::from_raw(err)),
    }
}

/// Sends the signal with number `signal` to `pid`.
///
/// Unlike `nix::sys::signal::kill`, this supports real-time signals.
pub fn send_signal(pid: Pid, signal: i32) -> nix::Result<()> {
    // SAFETY: `kill` takes no pointers, and the kernel rejects an invalid pid or
    // signal number with an error.
    let ret = unsafe { libc::kill(pid.as_raw(), signal) };
    Errno::result(ret).map(drop)
}

/// Waits for a child process to change state. Returns `None` if `WNOHANG` is set
/// and no child has changed state.
///
/// Unlike `nix::sys::wait::waitpid`, which reaps a child killed by a real-time
/// signal but returns `EINVAL`, this returns the status of such a child.
pub fn waitpid(pid: Pid, flags: WaitPidFlag) -> nix::Result<Option<(Pid, ExitStatus)>> {
    let mut status = 0;
    // SAFETY: `status` is a live, writable `c_int`, and `waitpid` does not keep
    // the pointer.
    let ret = unsafe { libc::waitpid(pid.as_raw(), &mut status, flags.bits()) };
    match Errno::result(ret)? {
        0 => Ok(None),
        pid => Ok(Some((Pid::from_raw(pid), ExitStatus::from_raw(status)))),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use nix::sys::signal::Signal::*;

    use super::*;

    #[test]
    fn test_conversion_from_string() {
        let mut test_sets = HashMap::new();
        test_sets.insert(SIGHUP, vec!["1", "HUP", "SIGHUP"]);
        test_sets.insert(SIGINT, vec!["2", "INT", "SIGINT"]);
        test_sets.insert(SIGQUIT, vec!["3", "QUIT", "SIGQUIT"]);
        test_sets.insert(SIGILL, vec!["4", "ILL", "SIGILL"]);
        test_sets.insert(SIGBUS, vec!["5", "BUS", "SIGBUS"]);
        test_sets.insert(SIGABRT, vec!["6", "ABRT", "IOT", "SIGABRT", "SIGIOT"]);
        test_sets.insert(SIGTRAP, vec!["7", "TRAP", "SIGTRAP"]);
        test_sets.insert(SIGFPE, vec!["8", "FPE", "SIGFPE"]);
        test_sets.insert(SIGKILL, vec!["9", "KILL", "SIGKILL"]);
        test_sets.insert(SIGUSR1, vec!["10", "USR1", "SIGUSR1"]);
        test_sets.insert(SIGSEGV, vec!["11", "SEGV", "SIGSEGV"]);
        test_sets.insert(SIGUSR2, vec!["12", "USR2", "SIGUSR2"]);
        test_sets.insert(SIGPIPE, vec!["13", "PIPE", "SIGPIPE"]);
        test_sets.insert(SIGALRM, vec!["14", "ALRM", "SIGALRM"]);
        test_sets.insert(SIGTERM, vec!["15", "TERM", "SIGTERM"]);
        test_sets.insert(SIGSTKFLT, vec!["16", "STKFLT", "SIGSTKFLT"]);
        test_sets.insert(SIGCHLD, vec!["17", "CHLD", "SIGCHLD"]);
        test_sets.insert(SIGCONT, vec!["18", "CONT", "SIGCONT"]);
        test_sets.insert(SIGSTOP, vec!["19", "STOP", "SIGSTOP"]);
        test_sets.insert(SIGTSTP, vec!["20", "TSTP", "SIGTSTP"]);
        test_sets.insert(SIGTTIN, vec!["21", "TTIN", "SIGTTIN"]);
        test_sets.insert(SIGTTOU, vec!["22", "TTOU", "SIGTTOU"]);
        test_sets.insert(SIGURG, vec!["23", "URG", "SIGURG"]);
        test_sets.insert(SIGXCPU, vec!["24", "XCPU", "SIGXCPU"]);
        test_sets.insert(SIGXFSZ, vec!["25", "XFSZ", "SIGXFSZ"]);
        test_sets.insert(SIGVTALRM, vec!["26", "VTALRM", "SIGVTALRM"]);
        test_sets.insert(SIGPROF, vec!["27", "PROF", "SIGPROF"]);
        test_sets.insert(SIGWINCH, vec!["28", "WINCH", "SIGWINCH"]);
        test_sets.insert(SIGIO, vec!["29", "IO", "SIGIO"]);
        test_sets.insert(SIGPWR, vec!["30", "PWR", "SIGPWR"]);
        test_sets.insert(SIGSYS, vec!["31", "SYS", "SIGSYS"]);
        for (signal, strings) in test_sets {
            for s in strings {
                assert_eq!(signal, Signal::try_from(s).unwrap().into_raw());
            }
        }
    }

    #[test]
    fn test_conversion_from_string_should_be_failed() {
        assert!(Signal::try_from("invalid").is_err())
    }
}
