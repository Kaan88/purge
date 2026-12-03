//! One consented service stop. The SCM checks live dependents when dispatching the control.

use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::ERROR_DEPENDENT_SERVICES_RUNNING;
use windows_sys::Win32::System::Services::{
    ControlServiceExW, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_STATUS_REASON_INFO,
    SERVICE_CONTROL_STATUS_REASON_PARAMSW, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_RUNS_IN_SYSTEM_PROCESS, SERVICE_STOP,
    SERVICE_STOP_REASON_FLAG_PLANNED, SERVICE_STOP_REASON_MAJOR_APPLICATION,
    SERVICE_STOP_REASON_MINOR_MAINTENANCE, SERVICE_WIN32_OWN_PROCESS,
};

use super::{
    SC_MANAGER_CONNECT, ScHandle, ScmStatus, Win32Error, open_manager, open_service,
    service_name_arg, status_of,
};
use crate::process::ProcessHandle;
use crate::rm::ShutdownResult;

pub(crate) fn approved(name: &str, process: &ProcessHandle, timeout: Duration) -> ShutdownResult {
    let action = || -> Result<ShutdownResult, String> {
        let name = service_name_arg(name).map_err(|e| e.to_string())?;
        let manager = open_manager(SC_MANAGER_CONNECT).map_err(|e| e.to_string())?;
        // Opening by the approved short name binds this handle to that service object. SCM won't
        // remove a marked service until its handles have closed.
        let service = open_service(&manager, &name, SERVICE_STOP | SERVICE_QUERY_STATUS)
            .map_err(stop_error)?;
        stop(
            &service,
            process.pid(),
            || process.has_exited() == Ok(false),
            timeout,
        )
    };
    action().unwrap_or_else(ShutdownResult::Unconfirmed)
}

trait ServiceControl {
    fn status(&self) -> Result<ScmStatus, u32>;
    fn send_stop(&self) -> Result<(), u32>;
}

impl ServiceControl for ScHandle {
    fn status(&self) -> Result<ScmStatus, u32> {
        status_of(self)
    }

    fn send_stop(&self) -> Result<(), u32> {
        let mut reason = SERVICE_CONTROL_STATUS_REASON_PARAMSW {
            dwReason: SERVICE_STOP_REASON_FLAG_PLANNED
                | SERVICE_STOP_REASON_MAJOR_APPLICATION
                | SERVICE_STOP_REASON_MINOR_MAINTENANCE,
            ..Default::default()
        };
        // SAFETY: service handle has SERVICE_STOP, and the reason structure lives through the call.
        if unsafe {
            ControlServiceExW(
                self.0,
                SERVICE_CONTROL_STOP,
                SERVICE_CONTROL_STATUS_REASON_INFO,
                (&mut reason as *mut SERVICE_CONTROL_STATUS_REASON_PARAMSW).cast(),
            )
        } == 0
        {
            return Err(Win32Error::last().code());
        }
        Ok(())
    }
}

fn stop(
    service: &impl ServiceControl,
    pid: u32,
    still_running: impl FnOnce() -> bool,
    timeout: Duration,
) -> Result<ShutdownResult, String> {
    let start = Instant::now();
    let status = service.status().map_err(stop_error)?;
    if status.process_id != pid || status.current_state != SERVICE_RUNNING || !still_running() {
        return Err("The approved service instance is no longer running".into());
    }
    if status.controls_accepted & SERVICE_ACCEPT_STOP == 0
        || status.service_type != SERVICE_WIN32_OWN_PROCESS
        || status.service_flags & SERVICE_RUNS_IN_SYSTEM_PROCESS != 0
    {
        return Err("The service no longer accepts an independent stop".into());
    }
    if start.elapsed() >= timeout {
        return Err("The service stop deadline elapsed before the request was sent".into());
    }
    // SCM itself serializes control dispatch and rejects a stop while a dependent is running.
    // The control call has Windows' own (up to 30 s) dispatch timeout. The polling below uses
    // only what remains of Purge's time budget. An accepted stop cannot be withdrawn.
    service.send_stop().map_err(stop_error)?;
    loop {
        let status = service.status().map_err(stop_error)?;
        if status.is_stopped() {
            return Ok(ShutdownResult::Closed);
        }
        if status.process_id != 0 && status.process_id != pid {
            return Err("The service started a new instance after the stop request".into());
        }
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Ok(ShutdownResult::Unresolved(
                "Windows did not confirm the service stopped before the deadline".into(),
            ));
        }
        std::thread::sleep(remaining.min(Duration::from_millis(100)));
    }
}

fn stop_error(code: u32) -> String {
    if code == ERROR_DEPENDENT_SERVICES_RUNNING {
        "Windows refused the stop because a dependent service is running".into()
    } else {
        format!("Service Control Manager returned Windows error {code}")
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[test]
    fn a_dependent_that_is_active_at_dispatch_blocks_the_stop() {
        struct FakeScm(Cell<u32>);
        impl ServiceControl for FakeScm {
            fn status(&self) -> Result<ScmStatus, u32> {
                assert_eq!(self.0.get(), 0, "a refused stop must not poll or retry");
                Ok(ScmStatus {
                    service_type: SERVICE_WIN32_OWN_PROCESS,
                    current_state: SERVICE_RUNNING,
                    controls_accepted: SERVICE_ACCEPT_STOP,
                    win32_exit_code: 0,
                    service_specific_exit_code: 0,
                    process_id: 42,
                    service_flags: 0,
                })
            }

            fn send_stop(&self) -> Result<(), u32> {
                self.0.set(self.0.get() + 1);
                Err(ERROR_DEPENDENT_SERVICES_RUNNING)
            }
        }
        let scm = FakeScm(Cell::new(0));
        assert_eq!(
            stop(&scm, 42, || true, Duration::from_secs(1)),
            Err("Windows refused the stop because a dependent service is running".into())
        );
        assert_eq!(scm.0.get(), 1);
    }
}
