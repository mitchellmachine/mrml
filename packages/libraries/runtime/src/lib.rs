#![no_std]
#![feature(coerce_unsized, pin_coerce_unsized_trait, unsize)]

mod args;
mod channel;
mod env;
mod file;
mod map;
mod net;
mod net_address;
pub use net_address::{ResolvedEndpoints, SocketEndpointObservation, resolve_ip_endpoints};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use mrml_linux::RouteChangeMonitor;
#[cfg(windows)]
pub use mrml_windows::RouteChangeMonitor;
mod output;
mod owned;
mod process;
mod stdin;
mod sync;
mod text;
mod thread;
mod time;
mod vector;
mod zeroize;

#[cfg(windows)]
pub use mrml_windows::{LockedPages, is_git_owner_pipe, seal_git_fixture, unlock_git_fixture, forget_git_fixture, approved_git_pipe_image, same_logon_child, publish_git_reservation, discard_git_reservation, submit_git_key_notice};

pub use args::{command_arguments, command_arguments_preserving_empty};
pub use channel::{
    Receiver, RecvError, SendError, Sender, TryRecvError, TrySendError, blocking_channel,
    sync_channel,
};
pub use env::{environment_variable, environment_variable_is_set};
pub use file::sync_directory;
#[cfg(any(windows, target_os = "linux"))]
pub use file::read_directory_complete;
#[cfg(target_os = "linux")]
pub use file::{DirectoryCapability, DirectoryMetadata, FileMetadata};
pub use file::{
    BoundedReadError, FileAllocationError,
    DirectoryEntry, File, FileError, MappedFile, canonical_path, create_dir_all,
    create_new_directory, join_path, parent_path, path_exists, path_is_absolute, path_is_directory,
    path_is_file, read_directory, read_file, read_file_bounded, read_file_text,
    read_file_text_bounded, read_file_text_with_limit, remove_dir_all, remove_file, rename_file,
    write_file, write_new_file,
    write_secret_file,
};
pub use map::OrderedMap;
#[cfg(target_os = "linux")]
pub use mrml_linux::effective_user_id;
#[cfg(unix)]
pub use mrml_linux::write_stdout as write_stdout_bytes;
#[cfg(windows)]
pub use mrml_windows::{is_local_fixed_drive, write_stdout as write_stdout_bytes};
#[cfg(target_os = "linux")]
pub use net::UnixStream;
pub use net::{IoBudget, NetError, SocketAddress, TcpListener, TcpStream, UdpSocket};
pub use output::{write_stderr, write_stdout};
pub use owned::Owned;
pub use process::{
    Child, Command, ExitStatus, Output, PipedChild, ProcessError, process_id, temporary_directory,
};
pub use stdin::{
    StdinError, read_stdin_line, read_stdin_secret_bounded, read_stdin_to_end,
    read_stdin_to_end_bounded,
};
pub use sync::{OnceCell, Shared, SpinMutex, SpinMutexGuard};
pub use text::Text;
pub use thread::{
    JoinHandle, JoinObservation, PendingJoin, available_parallelism, sleep_millis, spawn_detached,
    spawn_joinable, yield_now,
};
pub use time::{Instant, unix_time_seconds};
pub use vector::{TryReserveError, Vector};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RandomError;

impl core::fmt::Display for RandomError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("operating-system cryptographic random generator failed")
    }
}

impl core::error::Error for RandomError {}

pub fn fill_random(output: &mut [u8]) -> Result<(), RandomError> {
    #[cfg(windows)]
    let success = mrml_windows::fill_random(output);
    #[cfg(unix)]
    let success = mrml_linux::fill_random(output);
    success.then_some(()).ok_or(RandomError)
}

#[cfg(windows)]
pub fn visit_root_certificates(visitor: impl FnMut(&[u8]) -> bool) -> bool {
    mrml_windows::visit_root_certificates(visitor)
}

#[cfg(test)]
mod random_tests {
    #[test]
    fn os_random_fills_independent_buffers() {
        let mut first = [0u8; 64];
        let mut second = [0u8; 64];
        super::fill_random(&mut first).unwrap();
        super::fill_random(&mut second).unwrap();
        assert_ne!(first, [0u8; 64]);
        assert_ne!(first, second);
    }
}

pub fn exit_process(status: i32) -> ! {
    #[cfg(windows)]
    {
        mrml_windows::exit_process(status)
    }
    #[cfg(unix)]
    {
        mrml_linux::exit_process(status)
    }
}

#[macro_export]
macro_rules! mrml_entrypoint {
    ($application_main:path) => {
        #[cfg(not(test))]
        #[panic_handler]
        fn mrml_panic(_information: &core::panic::PanicInfo<'_>) -> ! {
            let _ = $crate::write_stderr(format_args!("MRML terminated after a panic\n"));
            $crate::exit_process(101)
        }

        #[cfg(not(test))]
        #[unsafe(no_mangle)]
        pub extern "C" fn rust_eh_personality() {}

        #[cfg(not(test))]
        #[unsafe(no_mangle)]
        pub extern "C" fn main(
            _argument_count: core::ffi::c_int,
            _argument_values: *const *const core::ffi::c_char,
        ) -> core::ffi::c_int {
            match $application_main() {
                Ok(()) => 0,
                Err(error) => {
                    $crate::mrml_eprintln!("error: {error}");
                    1
                }
            }
        }
    };
}
