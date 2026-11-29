use std::fs::File;
use std::io::{ErrorKind, IoSliceMut, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};

/// Receives and drains a container's PTY, like recvtty --no-stdin --mode single.
#[derive(Debug)]
pub struct ConsoleCapture {
    stop: Arc<AtomicBool>,
    reader: Option<JoinHandle<Result<()>>>,
}

impl ConsoleCapture {
    pub fn receive(listener: UnixListener, mut output: File) -> Result<Self> {
        listener.set_nonblocking(true)?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        bail!("timed out waiting for console socket connection");
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) => return Err(err.into()),
            }
        };
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;

        let mut buf = [0u8; 4096];
        let mut iov = [IoSliceMut::new(&mut buf)];
        let mut space = nix::cmsg_space!([RawFd; 1]);
        let msg = recvmsg::<()>(
            stream.as_raw_fd(),
            &mut iov,
            Some(&mut space),
            MsgFlags::MSG_CMSG_CLOEXEC,
        )
        .context("failed to receive console PTY")?;
        let mut descriptors = Vec::new();
        for cmsg in msg.cmsgs()? {
            if let ControlMessageOwned::ScmRights(fds) = cmsg {
                for fd in fds {
                    // SAFETY: SCM_RIGHTS transfers ownership of newly received fds.
                    descriptors.push(unsafe { OwnedFd::from_raw_fd(fd) });
                }
            }
        }
        if msg.bytes == 0 && descriptors.is_empty() {
            bail!(
                "console socket closed before receiving a PTY fd; the runtime may have failed to start"
            );
        }
        if msg.flags.contains(MsgFlags::MSG_CTRUNC) || descriptors.len() != 1 {
            bail!(
                "expected exactly one PTY fd on the console socket (received {}, bytes {}, flags {:?})",
                descriptors.len(),
                msg.bytes,
                msg.flags
            );
        }

        let master = descriptors.pop().unwrap();
        let flags = OFlag::from_bits_truncate(fcntl(&master, FcntlArg::F_GETFL)?);
        fcntl(&master, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let reader = thread::spawn(move || -> Result<()> {
            let mut master = File::from(master);
            let mut chunk = [0u8; 4096];
            loop {
                // Attempt a final read when stopping so already queued output is
                // observed even if the container has been silent until now.
                let finish = stopping.load(Ordering::Acquire);
                match master.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => output.write_all(&chunk[..n])?,
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        if !finish {
                            thread::sleep(Duration::from_millis(10));
                        }
                    }
                    Err(err) if err.raw_os_error() == Some(nix::libc::EIO) => break,
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err.into()),
                }
                if finish {
                    break;
                }
            }
            Ok(())
        });
        Ok(Self {
            stop,
            reader: Some(reader),
        })
    }

    /// Stop the receiver and wait for its writes before checking the output file.
    pub fn finish(&mut self) -> Result<()> {
        self.stop.store(true, Ordering::Release);
        if let Some(reader) = self.reader.take() {
            reader
                .join()
                .map_err(|_| anyhow!("console reader panicked"))??;
        }
        Ok(())
    }
}

impl Drop for ConsoleCapture {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}
