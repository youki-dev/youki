use std::collections::HashMap;
use std::ffi::CString;

use oci_spec::runtime::Spec;

pub mod default;

pub static EMPTY: Vec<String> = Vec::new();

#[derive(Debug, thiserror::Error)]
pub enum ExecutorError {
    #[error("invalid argument")]
    InvalidArg,
    #[error("failed to execute workload")]
    Execution(#[from] Box<dyn std::error::Error + Send + Sync>),
    #[error("{0}")]
    Other(String),
    #[error("{0} executor can't handle spec")]
    CantHandle(&'static str),
}

#[derive(Debug, thiserror::Error)]
pub enum ExecutorValidationError {
    #[error("{0} executor can't handle spec")]
    CantHandle(&'static str),
    #[error("{0}")]
    ArgValidationError(String),
}

#[derive(Debug, thiserror::Error)]
pub enum ExecutorSetEnvsError {
    #[error("failed to set envs")]
    SetEnvs(#[from] Box<dyn std::error::Error + Send + Sync>),
    #[error("{0}")]
    Other(String),
}

// Here is an explanation about the complexity below regarding to
// CloneBoxExecutor and Executor traits. This is one of the places rust actually
// makes our life harder. The usecase for the executor is to allow users of
// `libcontainer` to pass in a closure like function where the actual execution
// of the container workload can be defined by user. To maximize the flexibility
// for the users, we use trait object to allow users to pass in a closure like
// objects, so the function can container any number of variables through the
// structure. This is similar to the Fn family of traits that rust std lib has.
// However, our usecase has a little bit more complexity than the Fn family of
// traits. We require the struct implementing this Executor traits to be
// cloneable, so we can pass the struct across fork/clone process boundary with
// memory safety. We can't make the Executor trait to require Clone trait
// because doing so will make the Executor trait not object safe. Part of the
// reason is that without the CloneBoxExecutor trait, the default clone
// implementation for Box<dyn trait> will first unwrap the box. However, the
// `dyn trait` inside the box doesn't have a size, which violates the object
// safety requirement for a trait. To work around this, we implement our own
// CloneBoxExecutor trait, which is object safe.
//
// Note to future maintainers: if you find a better way to do this or Rust
// introduced some new magical feature to simplify this logic, please consider
// to refactor this part.

pub trait CloneBoxExecutor {
    fn clone_box(&self) -> Box<dyn Executor>;
}

pub trait Executor: CloneBoxExecutor {
    /// Executes the workload
    fn exec(&self, spec: &Spec) -> Result<(), ExecutorError>;

    /// Executors that run a workload in-process must call `notify_started` after
    /// setup succeeds, just before entering the workload. For native executors
    /// the kernel signals success by closing the notification pipe on exec.
    fn exec_with_notify(
        &self,
        spec: &Spec,
        _notify_started: &mut dyn FnMut(),
    ) -> Result<(), ExecutorError> {
        self.exec(spec)
    }

    /// Validate if the spec can be executed by the executor. This step runs
    /// after the container init process is created, entered into the correct
    /// namespace and cgroups, and pivot_root into the rootfs. But this step
    /// runs before waiting for the container start signal.
    fn validate(&self, spec: &Spec) -> Result<(), ExecutorValidationError>;

    /// Set environment variables for the container process to be executed.
    /// This step runs after the container init process is created, entered
    /// into the correct namespace and cgroups, and pivot_root into the rootfs.
    /// But this step runs before waiting for the container start signal.
    /// The host's environment variables are not cleared yet at this point.
    /// They should be cleared explicitly if needed.
    fn setup_envs(&self, envs: HashMap<String, String>) -> Result<(), ExecutorSetEnvsError> {
        // The default implementation resets the process env based on the OCI spec.
        //
        // This runs in the container init process, which is cloned from a
        // process that may have other threads (e.g. a tokio runtime embedding
        // libcontainer). Only the calling thread survives the clone, so a lock
        // that one of the other threads held at that moment is never released
        // in the child. Both `std::env` and the libc functions that modify the
        // environment (`setenv`, `clearenv`, ... on glibc) take such a lock.
        // Build the new environment here and point `environ` to it instead,
        // which doesn't need any lock.

        // The libc crate only declares `environ` for glibc.
        unsafe extern "C" {
            static mut environ: *mut *mut libc::c_char;
        }

        // Validate the spec's envs before touching the environment, so that an
        // invalid entry leaves it unchanged.
        let entries = envs
            .into_iter()
            .map(|(key, value)| {
                if key.is_empty() || key.contains(['=', '\0']) {
                    return Err(ExecutorSetEnvsError::Other(format!(
                        "invalid environment variable name {key:?}"
                    )));
                }
                CString::new(format!("{key}={value}")).map_err(|_| {
                    ExecutorSetEnvsError::Other(format!(
                        "value of environment variable {key:?} contains a nul byte"
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        // `environ` has to stay valid for the rest of the process's life, so
        // the entries and the array are leaked on purpose.
        let new_environ: Vec<*mut libc::c_char> = entries
            .into_iter()
            .map(CString::into_raw)
            .chain(std::iter::once(std::ptr::null_mut()))
            .collect();

        // SAFETY: `new_environ` is a NULL terminated array of NUL terminated
        // "key=value" strings, and none of them is ever freed. The init
        // process is single threaded, so nothing else accesses `environ`
        // concurrently.
        unsafe { environ = new_environ.leak().as_mut_ptr() };

        Ok(())
    }
}

impl<T> CloneBoxExecutor for T
where
    T: 'static + Executor + Clone,
{
    fn clone_box(&self) -> Box<dyn Executor> {
        Box::new(self.clone())
    }
}

impl Clone for Box<dyn Executor> {
    fn clone(&self) -> Self {
        self.clone_box()
    }
}
