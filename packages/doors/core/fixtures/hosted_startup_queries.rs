//! Read exact caller-owned startup data from two independent hosted sessions.

#![forbid(unsafe_code)]

use mrml_windows_compat::{
    current_directory::DirectoryRead,
    hosted_startup::{EnvironmentBlockError, EnvironmentValueRead},
    startup_session::{StartupSession, StartupSessionError},
};

const UNTOUCHED: u16 = 0xffff;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn check_snapshot(
    session: &StartupSession<'_>,
    command: &str,
    directory: &[u16],
    environment: &str,
) {
    assert_eq!(
        session.process().command_line().unwrap().raw_units(),
        wide(command)
    );
    assert_eq!(session.environment().as_units(), wide(environment));
    let mut copied_directory = [UNTOUCHED; 8];
    let current_directory = session.current_directory();
    assert_eq!(
        current_directory.read_into(&mut []),
        DirectoryRead::Required(directory.len() as u32)
    );
    assert_eq!(
        current_directory.read_into(&mut copied_directory),
        DirectoryRead::Written(directory.len() as u32 - 1)
    );
    assert_eq!(&copied_directory[..directory.len()], directory);
    assert_eq!(copied_directory[directory.len()], UNTOUCHED);
}

fn check_value(session: &StartupSession<'_>, value: &[u16]) {
    let environment = session.environment();
    let mut destination = [UNTOUCHED; 8];
    let required = value.len() + 1;
    assert_eq!(
        environment.read_value_into("mOdE", &mut []),
        EnvironmentValueRead::Required(required as u32)
    );
    assert_eq!(
        environment.read_value_into("mOdE", &mut destination[..value.len()]),
        EnvironmentValueRead::Required(required as u32)
    );
    assert_eq!(destination, [UNTOUCHED; 8]);
    assert_eq!(
        environment.read_value_into("mOdE", &mut destination[..required]),
        EnvironmentValueRead::Written(value.len() as u32)
    );
    assert_eq!(&destination[..value.len()], value);
    assert_eq!(destination[value.len()], 0);
    assert_eq!(destination[required..], [UNTOUCHED; 8][required..]);
}

fn check_case_insensitive_lookup_with_shared_prefixes() {
    let original = wide("Mode=one\0MODE2=two\0Mode_Alt=\0\0");
    let session = StartupSession::start(&[65, 0], &original, &[81, 58, 92, 0], None).unwrap();
    let environment = session.environment();
    let mut value = [UNTOUCHED; 5];

    assert_eq!(environment.value("mOdE"), Some(wide("one").as_slice()));
    assert_eq!(environment.value("mode2"), Some(wide("two").as_slice()));
    assert_eq!(
        environment.read_value_into("MoDe2", &mut value),
        EnvironmentValueRead::Written(3)
    );
    assert_eq!(value[..4], wide("two\0"));
    assert_eq!(value[4], UNTOUCHED);
    let previous = value;

    assert_eq!(
        environment.read_value_into("moDE1", &mut value),
        EnvironmentValueRead::Missing
    );
    assert_eq!(value, previous);
    assert_eq!(
        environment.read_value_into("mOdE_aLt", &mut value[..1]),
        EnvironmentValueRead::Written(0)
    );
    assert_eq!(value[0], 0);
    assert_eq!(value[1..], previous[1..]);
    assert_eq!(environment.as_units(), original);
}

fn main() {
    check_case_insensitive_lookup_with_shared_prefixes();
    const FIRST_COMMAND: &str = "first \"\"\0";
    const FIRST_ENV: &str = "EMPTY=\0Mode=\u{1f642}=\0\0";
    const PEER_COMMAND: &str = "peer z\0";
    const PEER_ENV: &str = "MODE=\u{e9}\u{1f680}Z\0\0";
    let mut command = wide(FIRST_COMMAND);
    let mut environment = wide(FIRST_ENV);
    let mut directory = wide("Q:\\\u{e9}\0");
    let first = StartupSession::start(&command, &environment, &directory, None).unwrap();

    command = wide(PEER_COMMAND);
    environment = wide(PEER_ENV);
    directory = wide("R:\\\u{1f680}\0");
    let mut peer_stdout = [0xa5; 4];
    assert!(matches!(
        StartupSession::start(
            &command,
            &wide("Mode=\0MODE=two\0\0"),
            &directory,
            Some(&mut peer_stdout)
        ),
        Err(StartupSessionError::Environment(
            EnvironmentBlockError::NamesNotStrictlySorted
        ))
    ));
    assert_eq!(peer_stdout, [0xa5; 4]);

    environment[7] = u16::from(b'Z');
    assert!(matches!(
        StartupSession::start(&command, &environment, &directory, Some(&mut peer_stdout)),
        Err(StartupSessionError::Environment(
            EnvironmentBlockError::InvalidUtf16
        ))
    ));
    assert_eq!(peer_stdout, [0xa5; 4]);
    check_snapshot(&first, FIRST_COMMAND, &[81, 58, 92, 0x00e9, 0], FIRST_ENV);

    environment[7] = 0xde80;
    let peer = StartupSession::start(&command, &environment, &directory, Some(&mut peer_stdout))
        .expect("retry with repaired input");
    command.fill(0);
    environment.fill(0);
    directory.fill(0);

    check_snapshot(
        &peer,
        PEER_COMMAND,
        &[82, 58, 92, 0xd83d, 0xde80, 0],
        PEER_ENV,
    );
    check_value(&peer, &[0x00e9, 0xd83d, 0xde80, 90]);
    check_snapshot(&first, FIRST_COMMAND, &[81, 58, 92, 0x00e9, 0], FIRST_ENV);
    check_value(&first, &[0xd83d, 0xde42, 61]);

    assert_eq!(
        first.environment().read_value_into("empty", &mut []),
        EnvironmentValueRead::Required(1)
    );
    let mut empty_or_absent = [UNTOUCHED; 2];
    assert_eq!(
        peer.environment()
            .read_value_into("empty", &mut empty_or_absent),
        EnvironmentValueRead::Missing
    );
    assert_eq!(empty_or_absent, [UNTOUCHED; 2]);
    assert_eq!(
        first
            .environment()
            .read_value_into("empty", &mut empty_or_absent),
        EnvironmentValueRead::Written(0)
    );
    assert_eq!(empty_or_absent, [0, UNTOUCHED]);

    println!("startup snapshots: first 3 environment units, peer 4; exact UTF-16");
    println!("short buffer unchanged; empty present in first and absent in peer");
    println!("invalid UTF-16 refused, peer startup succeeded after repair");
}
