//! A named service stop for Leftovers. The SCM checks live dependents at dispatch.

use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::ERROR_DEPENDENT_SERVICES_RUNNING;
use windows_sys::Win32::System::Services::{
    ControlServiceExW, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_STATUS_REASON_INFO,
    SERVICE_CONTROL_STATUS_REASON_PARAMSW, SERVICE_CONTROL_STOP, SERVICE_ERROR_CRITICAL,
    SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_RUNS_IN_SYSTEM_PROCESS,
    SERVICE_STOP, SERVICE_STOP_REASON_FLAG_PLANNED, SERVICE_STOP_REASON_MAJOR_APPLICATION,
    SERVICE_STOP_REASON_MINOR_MAINTENANCE, SERVICE_WIN32_OWN_PROCESS,
};

use super::{
    Config2Kind, SC_MANAGER_CONNECT, ScHandle, ScmConfig, ScmStatus, Win32Error, config2,
    open_manager, open_service, parse_u32, service_config, service_name_arg, status_of,
};
use crate::process::ProcessHandle;
use crate::rm::{ShutdownResult, protected_process};

mod image;
pub use image::ResolvedImage;

/// The consented service's SCM binary command and start type. Construction checks that it
/// is a regular, unprotected service in its own process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Configuration {
    name: String,
    binary_command: String,
    executable: ResolvedImage,
    start_type: u32,
}

impl Configuration {
    /// The executable resolved from the SCM binary command, without its arguments.
    pub fn executable(&self) -> &ResolvedImage {
        &self.executable
    }

    fn matches_approval(&self, approval: &Self) -> bool {
        self.name == approval.name
            && self.binary_command == approval.binary_command
            && self.start_type == approval.start_type
            && self.executable.id == approval.executable.id
    }
}

/// Reads the stop-relevant configuration through a query-only handle.
pub fn configuration(name: &str) -> Result<Configuration, String> {
    let service = open(name, 0)?;
    service.configuration(name)
}

pub(crate) fn check_available(name: &str) -> Result<(), String> {
    let service = open(name, SERVICE_QUERY_STATUS)?;
    let status = service.status().map_err(stop_error)?;
    check_status(&status)?;
    let config = service.configuration(name)?;
    service.verify_process(status.process_id, config.executable())?;
    Ok(())
}

fn open(name: &str, access: u32) -> Result<ScHandle, String> {
    let name = service_name_arg(name).map_err(|e| e.to_string())?;
    let manager = open_manager(SC_MANAGER_CONNECT).map_err(|e| e.to_string())?;
    open_service(&manager, &name, SERVICE_QUERY_CONFIG | access).map_err(stop_error)
}

fn from_config(
    name: &str,
    config: ScmConfig,
    launch_protected: Option<u32>,
    resolve: impl FnOnce(&str) -> Result<ResolvedImage, String>,
) -> Result<Configuration, String> {
    if config.service_type != SERVICE_WIN32_OWN_PROCESS {
        return Err("Stopping the service could affect other services".into());
    }
    if config.error_control >= SERVICE_ERROR_CRITICAL || launch_protected != Some(0) {
        return Err("Windows service protection could not be ruled out".into());
    }
    let executable = resolve(&config.binary_path)?;
    Ok(Configuration {
        name: name.to_owned(),
        binary_command: config.binary_path,
        executable,
        start_type: config.start_type,
    })
}

/// The outcome against the service name, with the process observed before sending STOP, if any.
#[derive(Debug)]
pub struct StopResult {
    /// PID and Windows FILETIME creation time observed before dispatch, where available.
    pub process: Option<(u32, Option<u64>)>,
    /// What the SCM confirmed about the service.
    pub outcome: ShutdownResult,
}

/// Binds STOP to the approved service name. Checks the current configuration on that SCM handle
/// and asks the caller to revalidate the executable's path. Old process IDs convey no authority.
pub fn approved(
    approval: &Configuration,
    validate_path: impl FnOnce(&ResolvedImage) -> bool,
    deadline: Instant,
) -> StopResult {
    // SCM won't remove a marked service until open handles to it have closed.
    match open(&approval.name, SERVICE_STOP | SERVICE_QUERY_STATUS) {
        Ok(service) => stop(&service, approval, validate_path, deadline),
        Err(reason) => StopResult {
            process: None,
            outcome: ShutdownResult::Unconfirmed(reason),
        },
    }
}

trait ServiceControl {
    fn configuration(&self, name: &str) -> Result<Configuration, String>;
    fn status(&self) -> Result<ScmStatus, u32>;
    fn verify_process(&self, pid: u32, binary: &ResolvedImage) -> Result<Option<u64>, String>;
    fn send_stop(&self) -> Result<(), u32>;
}

impl ServiceControl for ScHandle {
    fn configuration(&self, name: &str) -> Result<Configuration, String> {
        let launch =
            config2(self, Config2Kind::LaunchProtected, parse_u32).map_err(|e| e.to_string())?;
        let config = service_config(self).map_err(|e| e.to_string())?;
        from_config(name, config, launch, image::configured)
    }

    fn status(&self) -> Result<ScmStatus, u32> {
        status_of(self)
    }

    fn verify_process(&self, pid: u32, binary: &ResolvedImage) -> Result<Option<u64>, String> {
        let process =
            ProcessHandle::open(pid).map_err(|_| "The service process could not be inspected")?;
        if image::live(&protected_process(&process)?)?.id != binary.id {
            return Err("The running service image differs from its approved binary".into());
        }
        Ok(process.creation_time().ok())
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
    approval: &Configuration,
    validate_path: impl FnOnce(&ResolvedImage) -> bool,
    deadline: Instant,
) -> StopResult {
    let mut process = None;
    let dispatch = || -> Result<(), String> {
        let status = service.status().map_err(stop_error)?;
        if status.process_id != 0 {
            process = Some((status.process_id, None));
        }
        check_status(&status)?;
        let created = service.verify_process(status.process_id, approval.executable())?;
        process = Some((status.process_id, created));
        let current = service.configuration(&approval.name)?;
        if !current.matches_approval(approval) || !validate_path(current.executable()) {
            return Err("The service configuration or its protected binary path changed".into());
        }
        if Instant::now() >= deadline {
            return Err("The shutdown time limit was reached before the service stop".into());
        }
        // The SCM rejects live dependents at dispatch. Windows can spend up to 30 seconds in
        // this call. Once it accepts STOP, the request cannot be withdrawn.
        service.send_stop().map_err(stop_error)
    };
    let outcome = match dispatch() {
        Ok(()) => wait_stopped(service, process.map(|(pid, _)| pid), deadline),
        Err(reason) => ShutdownResult::Unconfirmed(reason),
    };
    StopResult { process, outcome }
}

fn check_status(status: &ScmStatus) -> Result<(), String> {
    if status.current_state != SERVICE_RUNNING
        || status.process_id == 0
        || status.controls_accepted & SERVICE_ACCEPT_STOP == 0
        || status.service_type != SERVICE_WIN32_OWN_PROCESS
        || status.service_flags & SERVICE_RUNS_IN_SYSTEM_PROCESS != 0
    {
        return Err("The service does not accept an independent stop".into());
    }
    Ok(())
}

fn wait_stopped(
    service: &impl ServiceControl,
    observed_pid: Option<u32>,
    deadline: Instant,
) -> ShutdownResult {
    loop {
        let status = match service.status() {
            Ok(status) => status,
            Err(code) => {
                return ShutdownResult::Unresolved(format!(
                    "Windows accepted the stop but its status could not be read ({code})"
                ));
            }
        };
        if status.is_stopped() {
            return ShutdownResult::Closed;
        }
        if status.process_id != 0 && Some(status.process_id) != observed_pid {
            return ShutdownResult::Unresolved(
                "Windows accepted the stop and the service is running under a different PID".into(),
            );
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return ShutdownResult::Unresolved(
                "Windows did not confirm the service stopped before the deadline".into(),
            );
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
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;

    use super::*;
    use windows_sys::Win32::System::Services::{SERVICE_STOPPED, SERVICE_WIN32_SHARE_PROCESS};

    struct FakeScm {
        config: Result<Configuration, String>,
        statuses: RefCell<VecDeque<Result<ScmStatus, u32>>>,
        dispatch: Result<(), u32>,
        sent: Cell<u32>,
    }

    impl ServiceControl for FakeScm {
        fn configuration(&self, name: &str) -> Result<Configuration, String> {
            assert_eq!(name, "VendorSvc");
            self.config.clone()
        }
        fn status(&self) -> Result<ScmStatus, u32> {
            self.statuses
                .borrow_mut()
                .pop_front()
                .expect("unexpected status read")
        }
        fn verify_process(&self, pid: u32, _: &ResolvedImage) -> Result<Option<u64>, String> {
            Ok(Some(u64::from(pid) * 2))
        }
        fn send_stop(&self) -> Result<(), u32> {
            self.sent.set(self.sent.get() + 1);
            self.dispatch
        }
    }

    fn config(service_type: u32, start_type: u32, binary: &str) -> Result<Configuration, String> {
        from_config(
            "VendorSvc",
            ScmConfig {
                service_type,
                start_type,
                error_control: 0,
                binary_path: binary.into(),
                load_order_group: None,
                tag_id: 0,
                dependencies: vec![],
                service_start_name: None,
                display_name: None,
            },
            Some(0),
            |command| {
                Ok(ResolvedImage {
                    path: crate::cmdline::split(command).unwrap().exe,
                    id: crate::fs::FileId {
                        volume_serial: 1,
                        id: [9; 16],
                    },
                })
            },
        )
    }

    fn approval() -> Configuration {
        config(
            SERVICE_WIN32_OWN_PROCESS,
            2,
            r#""C:\Program Files\Vendor\service.exe" -run"#,
        )
        .unwrap()
    }

    fn status(pid: u32, current_state: u32) -> ScmStatus {
        ScmStatus {
            service_type: SERVICE_WIN32_OWN_PROCESS,
            current_state,
            controls_accepted: SERVICE_ACCEPT_STOP,
            win32_exit_code: 0,
            service_specific_exit_code: 0,
            process_id: pid,
            service_flags: 0,
        }
    }

    fn fake(config: Result<Configuration, String>, after: Result<ScmStatus, u32>) -> FakeScm {
        FakeScm {
            config,
            statuses: RefCell::new([Ok(status(42, SERVICE_RUNNING)), after].into()),
            dispatch: Ok(()),
            sent: Cell::new(0),
        }
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(1)
    }

    #[test]
    fn a_dependent_that_is_active_at_dispatch_blocks_the_stop() {
        let mut scm = fake(Ok(approval()), Ok(status(0, SERVICE_STOPPED)));
        scm.dispatch = Err(ERROR_DEPENDENT_SERVICES_RUNNING);
        assert_eq!(
            stop(&scm, &approval(), |_| true, deadline()).outcome,
            ShutdownResult::Unconfirmed(
                "Windows refused the stop because a dependent service is running".into()
            )
        );
        assert_eq!(scm.sent.get(), 1);
        assert_eq!(
            scm.statuses.borrow().len(),
            1,
            "a refused stop must not poll or retry"
        );
    }

    #[test]
    fn a_restarted_service_is_stopped_by_name_and_reports_the_live_pid() {
        let scm = fake(Ok(approval()), Ok(status(0, SERVICE_STOPPED)));
        let stopped = stop(&scm, &approval(), |_| true, deadline());
        assert_eq!(scm.sent.get(), 1);
        assert_eq!(stopped.process, Some((42, Some(84))));
        assert_eq!(stopped.outcome, ShutdownResult::Closed);
    }

    #[test]
    fn changed_configuration_or_loss_of_the_protected_path_refuses_dispatch() {
        let approved = approval();
        for changed in [
            config(
                SERVICE_WIN32_OWN_PROCESS,
                2,
                r"C:\SomewhereElse\service.exe",
            ),
            config(
                SERVICE_WIN32_OWN_PROCESS,
                2,
                r#""C:\Program Files\Vendor\service.exe" -other"#,
            ),
            config(SERVICE_WIN32_OWN_PROCESS, 3, &approved.binary_command),
            config(SERVICE_WIN32_SHARE_PROCESS, 2, &approved.binary_command),
        ] {
            let scm = fake(changed, Ok(status(0, SERVICE_STOPPED)));
            assert!(matches!(
                stop(&scm, &approved, |_| true, deadline()).outcome,
                ShutdownResult::Unconfirmed(_)
            ));
            assert_eq!(scm.sent.get(), 0);
        }
        let scm = fake(Ok(approved.clone()), Ok(status(0, SERVICE_STOPPED)));
        assert!(matches!(
            stop(&scm, &approved, |_| false, deadline()).outcome,
            ShutdownResult::Unconfirmed(_)
        ));
        assert_eq!(scm.sent.get(), 0);
    }

    #[test]
    fn expired_deadline_blocks_the_service_dispatch() {
        let scm = fake(Ok(approval()), Ok(status(0, SERVICE_STOPPED)));
        assert!(matches!(
            stop(&scm, &approval(), |_| true, Instant::now()).outcome,
            ShutdownResult::Unconfirmed(reason) if reason.contains("time limit")
        ));
        assert_eq!(scm.sent.get(), 0);
    }

    #[test]
    fn status_failure_or_new_pid_after_an_accepted_stop_is_unresolved() {
        for status in [Err(5), Ok(status(43, SERVICE_RUNNING))] {
            let scm = fake(Ok(approval()), status);
            assert!(matches!(
                stop(&scm, &approval(), |_| true, deadline()).outcome,
                ShutdownResult::Unresolved(_)
            ));
            assert_eq!(scm.sent.get(), 1);
        }
    }
}
