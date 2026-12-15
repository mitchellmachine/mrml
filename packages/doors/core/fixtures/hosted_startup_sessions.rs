//! Two independent, session-owned Windows startup snapshots.

#![forbid(unsafe_code)]

use mrml_windows_compat::{
    FixtureError,
    current_directory::{DirectoryRead, MAX_CURRENT_DIRECTORY_UNITS},
    startup_session::StartupSession,
};

fn startup_line(session: &StartupSession<'_>) -> String {
    let mut arguments = session
        .process()
        .command_line()
        .expect("supplied command line")
        .args();
    assert!(arguments.next().is_some());
    assert_eq!(arguments.next(), Some(&[][..]));
    let recipient =
        String::from_utf16(arguments.next().expect("Unicode argument")).expect("valid argument");
    assert!(arguments.next().is_none());

    let environment = session.environment();
    let greeting = String::from_utf16(environment.value("gREETING").expect("supplied greeting"))
        .expect("valid greeting");
    let empty = match environment.value("EMPTY") {
        Some([]) => "present",
        None => "absent",
        Some(_) => panic!("the fixture only supplies an empty value"),
    };

    let mut path = [0; MAX_CURRENT_DIRECTORY_UNITS];
    let DirectoryRead::Written(count) = session.current_directory().read_into(&mut path) else {
        panic!("the bounded directory fits");
    };
    let path = String::from_utf16(&path[..count as usize]).expect("valid directory");
    format!("{path} | {greeting}, {recipient}! | EMPTY={empty}\n")
}

fn main() {
    let mut arguments = "example.exe \"\" \"雪 🌿\"\0"
        .encode_utf16()
        .collect::<Vec<_>>();
    let mut environment = "EMPTY=\0Greeting=Olá 🌍\0\0"
        .encode_utf16()
        .collect::<Vec<_>>();
    let mut directory = "Q:\\Atelier\\Café\0".encode_utf16().collect::<Vec<_>>();
    let mut first_output = [0; 128];
    let mut second_output = [0; 128];

    let mut first = StartupSession::start(
        &arguments,
        &environment,
        &directory,
        Some(&mut first_output),
    )
    .expect("first explicit startup");

    // Reuse the same caller allocations for a different process.
    arguments.clear();
    arguments.extend("example.exe \"\" \"Émile 🧭\"\0".encode_utf16());
    environment.clear();
    environment.extend("Greeting=Hej 🌙\0\0".encode_utf16());
    directory.clear();
    directory.extend("R:\\Lab\\Zürich\0".encode_utf16());

    let mut second = StartupSession::start(
        &arguments,
        &environment,
        &directory,
        Some(&mut second_output),
    )
    .expect("second explicit startup");
    arguments.fill(0);
    environment.fill(0);
    directory.fill(0);

    let first_line = startup_line(&first);
    assert_eq!(
        first_line,
        "Q:\\Atelier\\Café | Olá 🌍, 雪 🌿! | EMPTY=present\n"
    );
    assert_eq!(
        first.write_stdout(first_line.as_bytes()),
        Ok(first_line.len())
    );
    first.exit_process(0x8000_0025).expect("first modeled exit");
    assert_eq!(first.write_stdout(b"late"), Err(FixtureError::Exited));
    assert_eq!(second.process().exit_status(), None);
    assert!(second.process().output().is_empty());

    let second_line = startup_line(&second);
    assert_eq!(
        second_line,
        "R:\\Lab\\Zürich | Hej 🌙, Émile 🧭! | EMPTY=absent\n"
    );
    assert_eq!(
        second.write_stdout(second_line.as_bytes()),
        Ok(second_line.len())
    );
    second
        .exit_process(0xdead_beef)
        .expect("second modeled exit");

    assert_eq!(first.process().output(), first_line.as_bytes());
    assert_eq!(second.process().output(), second_line.as_bytes());
    assert_eq!(first.process().exit_status(), Some(0x8000_0025));
    assert_eq!(second.process().exit_status(), Some(0xdead_beef));
    print!(
        "first: {}",
        String::from_utf8_lossy(first.process().output())
    );
    print!(
        "second: {}",
        String::from_utf8_lossy(second.process().output())
    );
    println!(
        "modeled exits: {:#010x}, {:#010x}",
        first.process().exit_status().expect("first exit"),
        second.process().exit_status().expect("second exit")
    );
}
