//! Returns *nix signal enum value from passed string

use std::convert::TryFrom;

use nix::sys::signal::Signal as NixSignal;

/// POSIX Signal
///
/// Stored as a number because [`NixSignal`] has no real-time signals.
#[derive(Debug)]
pub struct Signal(i32);

#[derive(Debug, thiserror::Error)]
pub enum SignalError<T> {
    #[error("invalid signal: {0}")]
    InvalidSignal(T),
}

impl TryFrom<&str> for Signal {
    type Error = SignalError<String>;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        use NixSignal::*;

        if let Ok(number) = s.parse::<i32>() {
            return Signal::try_from(number).map_err(|_| SignalError::InvalidSignal(s.to_string()));
        }

        Ok(Signal::from(match s.to_ascii_uppercase().as_str() {
            "HUP" | "SIGHUP" => SIGHUP,
            "INT" | "SIGINT" => SIGINT,
            "QUIT" | "SIGQUIT" => SIGQUIT,
            "ILL" | "SIGILL" => SIGILL,
            "BUS" | "SIGBUS" => SIGBUS,
            "ABRT" | "IOT" | "SIGABRT" | "SIGIOT" => SIGABRT,
            "TRAP" | "SIGTRAP" => SIGTRAP,
            "FPE" | "SIGFPE" => SIGFPE,
            "KILL" | "SIGKILL" => SIGKILL,
            "USR1" | "SIGUSR1" => SIGUSR1,
            "SEGV" | "SIGSEGV" => SIGSEGV,
            "USR2" | "SIGUSR2" => SIGUSR2,
            "PIPE" | "SIGPIPE" => SIGPIPE,
            "ALRM" | "SIGALRM" => SIGALRM,
            "TERM" | "SIGTERM" => SIGTERM,
            "STKFLT" | "SIGSTKFLT" => SIGSTKFLT,
            "CHLD" | "SIGCHLD" => SIGCHLD,
            "CONT" | "SIGCONT" => SIGCONT,
            "STOP" | "SIGSTOP" => SIGSTOP,
            "TSTP" | "SIGTSTP" => SIGTSTP,
            "TTIN" | "SIGTTIN" => SIGTTIN,
            "TTOU" | "SIGTTOU" => SIGTTOU,
            "URG" | "SIGURG" => SIGURG,
            "XCPU" | "SIGXCPU" => SIGXCPU,
            "XFSZ" | "SIGXFSZ" => SIGXFSZ,
            "VTALRM" | "SIGVTALRM" => SIGVTALRM,
            "PROF" | "SIGPROF" => SIGPROF,
            "WINCH" | "SIGWINCH" => SIGWINCH,
            "IO" | "SIGIO" => SIGIO,
            "PWR" | "SIGPWR" => SIGPWR,
            "SYS" | "SIGSYS" => SIGSYS,
            _ => return Err(SignalError::InvalidSignal(s.to_string())),
        }))
    }
}

impl TryFrom<i32> for Signal {
    type Error = SignalError<i32>;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        // 0 sends no signal, but kill(2) still checks that the process exists.
        if (0..=libc::SIGRTMAX()).contains(&value) {
            Ok(Signal(value))
        } else {
            Err(SignalError::InvalidSignal(value))
        }
    }
}

impl From<NixSignal> for Signal {
    fn from(s: NixSignal) -> Self {
        Signal(s as i32)
    }
}

impl Signal {
    pub(crate) fn into_raw(self) -> i32 {
        self.0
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
        test_sets.insert(SIGHUP, vec!["HUP", "SIGHUP"]);
        test_sets.insert(SIGINT, vec!["INT", "SIGINT"]);
        test_sets.insert(SIGQUIT, vec!["QUIT", "SIGQUIT"]);
        test_sets.insert(SIGILL, vec!["ILL", "SIGILL"]);
        test_sets.insert(SIGBUS, vec!["BUS", "SIGBUS"]);
        test_sets.insert(SIGABRT, vec!["ABRT", "IOT", "SIGABRT", "SIGIOT"]);
        test_sets.insert(SIGTRAP, vec!["TRAP", "SIGTRAP"]);
        test_sets.insert(SIGFPE, vec!["FPE", "SIGFPE"]);
        test_sets.insert(SIGKILL, vec!["KILL", "SIGKILL"]);
        test_sets.insert(SIGUSR1, vec!["USR1", "SIGUSR1"]);
        test_sets.insert(SIGSEGV, vec!["SEGV", "SIGSEGV"]);
        test_sets.insert(SIGUSR2, vec!["USR2", "SIGUSR2"]);
        test_sets.insert(SIGPIPE, vec!["PIPE", "SIGPIPE"]);
        test_sets.insert(SIGALRM, vec!["ALRM", "SIGALRM"]);
        test_sets.insert(SIGTERM, vec!["TERM", "SIGTERM"]);
        test_sets.insert(SIGSTKFLT, vec!["STKFLT", "SIGSTKFLT"]);
        test_sets.insert(SIGCHLD, vec!["CHLD", "SIGCHLD"]);
        test_sets.insert(SIGCONT, vec!["CONT", "SIGCONT"]);
        test_sets.insert(SIGSTOP, vec!["STOP", "SIGSTOP"]);
        test_sets.insert(SIGTSTP, vec!["TSTP", "SIGTSTP"]);
        test_sets.insert(SIGTTIN, vec!["TTIN", "SIGTTIN"]);
        test_sets.insert(SIGTTOU, vec!["TTOU", "SIGTTOU"]);
        test_sets.insert(SIGURG, vec!["URG", "SIGURG"]);
        test_sets.insert(SIGXCPU, vec!["XCPU", "SIGXCPU"]);
        test_sets.insert(SIGXFSZ, vec!["XFSZ", "SIGXFSZ"]);
        test_sets.insert(SIGVTALRM, vec!["VTALRM", "SIGVTALRM"]);
        test_sets.insert(SIGPROF, vec!["PROF", "SIGPROF"]);
        test_sets.insert(SIGWINCH, vec!["WINCH", "SIGWINCH"]);
        test_sets.insert(SIGIO, vec!["IO", "SIGIO"]);
        test_sets.insert(SIGPWR, vec!["PWR", "SIGPWR"]);
        test_sets.insert(SIGSYS, vec!["SYS", "SIGSYS"]);
        for (signal, strings) in test_sets {
            for s in strings {
                assert_eq!(signal as i32, Signal::try_from(s).unwrap().into_raw());
            }
        }
    }

    #[test]
    fn test_conversion_from_number() {
        for signal in NixSignal::iterator() {
            let number = (signal as i32).to_string();
            assert_eq!(
                signal as i32,
                Signal::try_from(number.as_str()).unwrap().into_raw()
            );
        }
        // no signal, and real-time signals
        for number in [0, 34, 37, libc::SIGRTMAX()] {
            assert_eq!(
                number,
                Signal::try_from(number.to_string().as_str())
                    .unwrap()
                    .into_raw()
            );
        }
    }

    #[test]
    fn test_conversion_from_string_should_be_failed() {
        for s in ["invalid", "", "-1", "65"] {
            assert!(Signal::try_from(s).is_err(), "{s}");
        }
    }
}
