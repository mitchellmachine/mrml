//! Explicit directory metadata and arguments for an in-memory startup.

#![forbid(unsafe_code)]

use mrml_windows_compat::{
    ConsoleFixture, FixtureError, STD_OUTPUT_HANDLE,
    current_directory::{
        CurrentDirectory, CurrentDirectoryError, DirectoryRead, MAX_CURRENT_DIRECTORY_UNITS,
    },
    startup_session::{StartupSession, StartupSessionError},
};

fn check_directory_capacity_with_both_streams() {
    const LIMIT: usize = MAX_CURRENT_DIRECTORY_UNITS;
    assert_eq!(LIMIT, 260);
    let command = [u16::from(b'A'), 0];
    let environment = [0, 0];
    let mut label = [u16::from(b'x'); LIMIT + 1];
    label[..3].copy_from_slice(&[u16::from(b'Q'), u16::from(b':'), u16::from(b'\\')]);
    label[LIMIT] = 0;

    let mut out = [b'.'; 3];
    let mut err = [b'?'; 2];
    assert!(matches!(
        StartupSession::start_with_stderr(&command, &environment, &label, Some(&mut out), &mut err),
        Err(StartupSessionError::CurrentDirectory(
            CurrentDirectoryError::TooLong
        ))
    ));
    assert_eq!(out, *b"...");
    assert_eq!(err, *b"??");

    label[LIMIT - 1] = 0;
    let accepted = &label[..LIMIT];
    {
        let mut session = StartupSession::start_with_stderr(
            &command,
            &environment,
            accepted,
            Some(&mut out),
            &mut err,
        )
        .unwrap();
        let directory = session.current_directory();
        let mut destination = [0xffff; LIMIT + 1];
        assert_eq!(
            directory.read_into(&mut destination[..LIMIT - 1]),
            DirectoryRead::Required(LIMIT as u32)
        );
        assert_eq!(destination, [0xffff; LIMIT + 1]);
        assert_eq!(
            directory.read_into(&mut destination[..LIMIT]),
            DirectoryRead::Written((LIMIT - 1) as u32)
        );
        assert_eq!(&destination[..LIMIT], accepted);
        assert_eq!(destination[LIMIT - 1], 0);
        assert_eq!(destination[LIMIT], 0xffff);

        assert_eq!(
            session.write_stdout(b"long"),
            Err(FixtureError::OutputLimit)
        );
        assert!(session.process().output().is_empty());
        assert_eq!(session.write_stderr_prefix(b"!"), Ok(1));
        assert_eq!(session.write_stdout(b"ok"), Ok(2));
        session.exit_process(0).unwrap();
        let capture = session.retire_capture().unwrap();
        assert_eq!(capture.stdout(), b"ok");
        assert_eq!(capture.stderr(), Some(b"!".as_slice()));
    }
    assert_eq!(out, *b"ok.");
    assert_eq!(err, *b"!?");
}

fn main() {
    check_directory_capacity_with_both_streams();
    let command_line = "example.exe \"\" \"雪 🌿\"\0"
        .encode_utf16()
        .collect::<Vec<_>>();
    let directory_units = "Q:\\Atelier\\Café\0".encode_utf16().collect::<Vec<_>>();
    let directory = CurrentDirectory::parse(&directory_units).expect("supported startup directory");
    let mut short = [0xffff; 1];
    assert_eq!(directory.read_into(&mut short), DirectoryRead::Required(16));
    assert_eq!(short, [0xffff]);
    let mut path = [0xffff; 17];
    let DirectoryRead::Written(count) = directory.read_into(&mut path) else {
        panic!("directory should fit");
    };
    assert_eq!(count, 15);
    assert_eq!(path[count as usize], 0);
    assert_eq!(path[count as usize + 1], 0xffff);
    let path = String::from_utf16(&path[..count as usize]).expect("UTF-16 directory");

    let mut output = [0; 128];
    let mut process = ConsoleFixture::with_command_line(Some(&mut output), &command_line)
        .expect("valid hosted arguments");
    let argument = {
        let mut args = process.command_line().expect("supplied arguments").args();
        let program = String::from_utf16(args.next().expect("program")).expect("UTF-16 program");
        assert_eq!(program, "example.exe");
        assert_eq!(args.next(), Some(&[][..]));
        let argument =
            String::from_utf16(args.next().expect("third argument")).expect("UTF-16 argument");
        assert!(args.next().is_none());
        argument
    };

    let text = format!("directory: {path}\nargv[1]: <empty>\nargv[2]: {argument}\n");
    let stdout = process
        .get_std_handle(STD_OUTPUT_HANDLE)
        .expect("granted stdout");
    assert_eq!(process.write_file(stdout, text.as_bytes()), Ok(text.len()));
    assert_eq!(process.exit_status(), None);
    process
        .exit_process(0x8000_0025)
        .expect("first modeled exit");
    assert_eq!(
        process.output(),
        "directory: Q:\\Atelier\\Café\nargv[1]: <empty>\nargv[2]: 雪 🌿\n".as_bytes()
    );
    assert_eq!(process.exit_status(), Some(0x8000_0025));
    print!("{}", String::from_utf8_lossy(process.output()));
    println!(
        "modeled exit: {:#010x}",
        process.exit_status().expect("modeled exit")
    );
}
