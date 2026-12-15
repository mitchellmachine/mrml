//! Close one hosted output while the sibling stream continues.

#![forbid(unsafe_code)]

use mrml_windows_compat::{
    FixtureError, STD_OUTPUT_HANDLE,
    hosted::{HostedConsole, STD_ERROR_HANDLE},
};

fn main() {
    let mut first_stdout = [b'.'; 8];
    let mut first_stderr = [b'.'; 8];
    let mut second_stdout = [b'.'; 8];
    let mut second_stderr = [b'.'; 8];
    {
        let mut first = HostedConsole::new(Some(&mut first_stdout), Some(&mut first_stderr))
            .expect("first explicit grants");
        let mut second = HostedConsole::new(Some(&mut second_stdout), Some(&mut second_stderr))
            .expect("second explicit grants");
        let first_out = first.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
        let first_err = first.get_std_handle(STD_ERROR_HANDLE).unwrap();
        let second_out = second.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
        let second_err = second.get_std_handle(STD_ERROR_HANDLE).unwrap();

        assert_eq!(first.write_prefix(first_out, b"left"), Ok(4));
        assert_eq!(second.write_prefix(second_err, b"right"), Ok(5));
        assert_eq!(
            first.close_output(second_out),
            Err(FixtureError::InvalidHandle)
        );
        assert_eq!(first.close_output(first_out), Ok(()));
        assert_eq!(second.close_output(second_err), Ok(()));
        assert_eq!(
            first.close_output(first_out),
            Err(FixtureError::InvalidHandle)
        );
        assert_eq!(
            second.close_output(second_err),
            Err(FixtureError::InvalidHandle)
        );
        assert_eq!(
            first.write_prefix(first_out, b"x"),
            Err(FixtureError::InvalidHandle)
        );
        assert_eq!(
            second.write_prefix(second_err, b"x"),
            Err(FixtureError::InvalidHandle)
        );
        assert_eq!(first.write_prefix(first_err, b"warn"), Ok(4));
        assert_eq!(second.write_prefix(second_out, b"ok"), Ok(2));
        assert_eq!(first.stdout(), b"left");
        assert_eq!(first.stderr(), Some(&b"warn"[..]));
        assert_eq!(second.stdout(), b"ok");
        assert_eq!(second.stderr(), Some(&b"right"[..]));

        assert_eq!(first.exit_status(), None);
        assert_eq!(second.exit_status(), None);
        assert_eq!(first.exit_process(6), Ok(()));
        assert_eq!(second.exit_status(), None);
        assert_eq!(second.exit_process(0xDEAD_BEEF), Ok(()));
        assert_eq!(first.close_output(first_err), Err(FixtureError::Exited));
        assert_eq!(second.close_output(second_out), Err(FixtureError::Exited));
        assert_eq!(first.exit_status(), Some(6));
        assert_eq!(second.exit_status(), Some(0xDEAD_BEEF));
    }

    assert_eq!(first_stdout, *b"left....");
    assert_eq!(first_stderr, *b"warn....");
    assert_eq!(second_stdout, *b"ok......");
    assert_eq!(second_stderr, *b"right...");
    println!("first stdout closed: left; stderr continued: warn");
    println!("second stderr closed: right; stdout continued: ok");
    println!("modeled exits: 0x00000006, 0xdeadbeef; owner buffers unchanged after drop");
}
