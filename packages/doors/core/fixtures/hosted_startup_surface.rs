//! A caller reads the original command line, path, and environment of each session.

#![forbid(unsafe_code)]

use mrml_windows_compat::{
    command_line::CommandLineRead,
    current_directory::DirectoryRead,
    hosted_startup::{
        EnvironmentBlock, EnvironmentBlockError, EnvironmentNameError, EnvironmentValueRead,
        MAX_ENVIRONMENT_UNITS,
    },
    startup_session::StartupSession,
};

const GUARD: u16 = 0xffff;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn check_command(session: &StartupSession<'_>, original: &[u16], args: &[&[u16]]) {
    let command_line = session.process().command_line().unwrap();
    let length = original.len();
    let mut destination = [GUARD; 32];

    assert_eq!(command_line.raw_units(), original);
    assert!(command_line.args().eq(args.iter().copied()));
    assert_eq!(
        command_line.read_into(&mut []),
        CommandLineRead::Required(length as u32)
    );
    assert_eq!(
        command_line.read_into(&mut destination[..length - 1]),
        CommandLineRead::Required(length as u32)
    );
    assert_eq!(destination, [GUARD; 32]);
    assert_eq!(
        command_line.read_into(&mut destination[..length]),
        CommandLineRead::Written(length as u32 - 1)
    );
    assert_eq!(&destination[..length], original);
    assert!(destination[length..].iter().all(|&unit| unit == GUARD));

    let program = args[0];
    destination.fill(GUARD);
    assert_eq!(
        command_line.read_argument_into(0, &mut destination[..program.len()]),
        Some(CommandLineRead::Required(program.len() as u32 + 1))
    );
    assert_eq!(destination, [GUARD; 32]);
    assert_eq!(
        command_line.read_argument_into(0, &mut destination),
        Some(CommandLineRead::Written(program.len() as u32))
    );
    assert_eq!(&destination[..program.len()], program);
    assert_eq!(destination[program.len()], 0);
    assert!(
        destination[program.len() + 1..]
            .iter()
            .all(|&unit| unit == GUARD)
    );
}

fn check_directory(session: &StartupSession<'_>, expected: &[u16]) {
    let directory = session.current_directory();
    let length = expected.len();
    let mut destination = [GUARD; 8];
    assert_eq!(
        directory.read_into(&mut destination[..length - 1]),
        DirectoryRead::Required(length as u32)
    );
    assert_eq!(destination, [GUARD; 8]);
    assert_eq!(
        directory.read_into(&mut destination),
        DirectoryRead::Written(length as u32 - 1)
    );
    assert_eq!(&destination[..length], expected);
    assert!(destination[length..].iter().all(|&unit| unit == GUARD));
}

fn check_wide_environment(first: &StartupSession<'_>, peer: &StartupSession<'_>) {
    let first = first.environment();
    let peer = peer.environment();
    let name = wide("mOdE\0");
    let mut destination = [GUARD; 4];
    let mut overlong = [u16::from(b'A'); MAX_ENVIRONMENT_UNITS - 1];
    *overlong.last_mut().unwrap() = 0;

    assert_eq!(
        first.read_wide_value_into(&overlong, &mut destination),
        Err(EnvironmentNameError::TooLong)
    );
    assert_eq!(
        first.read_wide_value_into(&name[..name.len() - 1], &mut destination),
        Err(EnvironmentNameError::MissingTerminator)
    );
    for unsupported in [&[0][..], &[0xd800, 0], &[77, 0, 79, 0]] {
        assert_eq!(
            first.read_wide_value_into(unsupported, &mut destination),
            Err(EnvironmentNameError::UnsupportedName)
        );
    }
    assert_eq!(destination, [GUARD; 4]);

    assert_eq!(
        first.read_wide_value_into(&name, &mut destination[..2]),
        Ok(EnvironmentValueRead::Required(3))
    );
    assert_eq!(destination, [GUARD; 4]);
    assert_eq!(
        first.read_wide_value_into(&name, &mut destination[..3]),
        Ok(EnvironmentValueRead::Written(2))
    );
    assert_eq!(destination, [0xd83d, 0xde42, 0, GUARD]);
    assert_eq!(
        peer.read_wide_value_into(&name, &mut destination),
        Ok(EnvironmentValueRead::Written(2))
    );
    assert_eq!(destination, [79, 75, 0, GUARD]);

    let empty = wide("eMpTy\0");
    assert_eq!(
        peer.read_wide_value_into(&empty, &mut destination),
        Ok(EnvironmentValueRead::Missing)
    );
    assert_eq!(destination, [79, 75, 0, GUARD]);
    assert_eq!(
        first.read_wide_value_into(&empty, &mut destination[..1]),
        Ok(EnvironmentValueRead::Written(0))
    );
    assert_eq!(destination, [0, 75, 0, GUARD]);
}

fn check_unicode_queries(first: &StartupSession<'_>, peer: &StartupSession<'_>) {
    let first_env = first.environment();
    let peer_env = peer.environment();
    let name = wide("m\u{00d6}De\0");
    let mut destination = [GUARD; 5];
    assert_eq!(
        first_env.read_wide_value_into(&name, &mut destination[..2]),
        Ok(EnvironmentValueRead::Required(4))
    );
    assert_eq!(destination, [GUARD; 5]);
    assert_eq!(
        first_env.read_wide_value_into(&name, &mut destination[..4]),
        Ok(EnvironmentValueRead::Written(3))
    );
    assert_eq!(destination, [0xd83d, 0xde80, 0x00e9, 0, GUARD]);
    assert_eq!(
        peer_env.read_value_into("m\u{00f6}DE", &mut []),
        EnvironmentValueRead::Required(1)
    );
    assert_eq!(
        peer_env.read_value_into("m\u{00f6}DE", &mut destination),
        EnvironmentValueRead::Written(0)
    );
    assert_eq!(destination, [0, 0xde80, 0x00e9, 0, GUARD]);
    assert_eq!(first_env.value("\u{10400}"), Some(&[u16::from(b'D')][..]));
    assert_eq!(first_env.value("SS"), None);
    assert_eq!(
        EnvironmentBlock::parse(&wide("\u{00c9}=1\0\u{00e9}=2\0\0")),
        Err(EnvironmentBlockError::NamesNotStrictlySorted)
    );
    assert_eq!(
        EnvironmentBlock::parse(&wide("\u{ff21}=F\0\u{10428}=D\0\0")),
        Err(EnvironmentBlockError::NamesNotStrictlySorted)
    );

    let first_args = first.process().command_line().unwrap();
    let peer_args = peer.process().command_line().unwrap();
    destination.fill(GUARD);
    assert_eq!(
        first_args.read_argument_into(1, &mut []),
        Some(CommandLineRead::Required(1))
    );
    assert_eq!(
        first_args.read_argument_into(2, &mut destination[..1]),
        Some(CommandLineRead::Required(3))
    );
    assert_eq!(peer_args.read_argument_into(2, &mut destination), None);
    assert_eq!(destination, [GUARD; 5]);
    assert_eq!(
        first_args.read_argument_into(2, &mut destination[..3]),
        Some(CommandLineRead::Written(2))
    );
    assert_eq!(destination, [0xd83d, 0xde42, 0, GUARD, GUARD]);
    assert_eq!(
        peer_args.read_argument_into(1, &mut destination),
        Some(CommandLineRead::Written(1))
    );
    assert_eq!(destination, [0x00e9, 0, 0, GUARD, GUARD]);
    destination.fill(GUARD);
    assert_eq!(
        first_args.read_argument_into(1, &mut destination[..1]),
        Some(CommandLineRead::Written(0))
    );
    assert_eq!(destination, [0, GUARD, GUARD, GUARD, GUARD]);
    assert_eq!(
        first_args.read_argument_into(2, &mut destination[..1]),
        Some(CommandLineRead::Required(3))
    );
    assert_eq!(peer_args.read_argument_into(2, &mut destination), None);
    assert_eq!(destination, [0, GUARD, GUARD, GUARD, GUARD]);
}

fn check_quoted_token_and_original_command_line() {
    let original = wide("tool \"note \\\"two words\\\"\"  tail\t\0");
    let token = wide("note \"two words\"");
    let mut input = original.clone();
    let session = StartupSession::start(&input, &[0, 0], &[81, 58, 92, 0], None).unwrap();
    input.fill(GUARD);

    let command_line = session.process().command_line().unwrap();
    let mut arguments = command_line.args();
    assert_eq!(arguments.next(), Some(wide("tool").as_slice()));
    assert_eq!(arguments.next(), Some(token.as_slice()));
    assert_eq!(arguments.next(), Some(wide("tail").as_slice()));
    assert_eq!(arguments.next(), None);

    let mut copied_token = vec![GUARD; token.len() + 2];
    assert_eq!(
        command_line.read_argument_into(1, &mut copied_token[..token.len() + 1]),
        Some(CommandLineRead::Written(token.len() as u32))
    );
    assert_eq!(&copied_token[..token.len()], token);
    assert_eq!(&copied_token[token.len()..], &[0, GUARD]);

    let mut copied_line = vec![GUARD; original.len() + 1];
    assert_eq!(
        command_line.read_into(&mut copied_line),
        CommandLineRead::Written(original.len() as u32 - 1)
    );
    assert_eq!(&copied_line[..original.len()], original);
    assert_eq!(copied_line[original.len()], GUARD);
}

fn main() {
    check_quoted_token_and_original_command_line();
    let first_command = wide("\"A B\"  \"\" \"\u{1f642}\" \0");
    let peer_command = wide("B \"\u{e9}\"\0");
    let first = StartupSession::start(
        &first_command,
        &wide("EMPTY=\0Mode=\u{1f642}\0M\u{00f6}de=\u{1f680}\u{00e9}\0\u{00df}=sharp\0\u{10428}=D\0\u{ff21}=F\0\0"),
        &wide("Q:\\\u{e9}\0"),
        None,
    )
    .unwrap();
    let peer = StartupSession::start(
        &peer_command,
        &wide("MODE=OK\0M\u{00d6}DE=\0\0"),
        &wide("R:\\\u{1f680}\0"),
        None,
    )
    .unwrap();

    check_command(&peer, &peer_command, &[&[66], &[0x00e9]]);
    check_command(
        &first,
        &first_command,
        &[&[65, 32, 66], &[], &[0xd83d, 0xde42]],
    );
    check_directory(&first, &[81, 58, 92, 0x00e9, 0]);
    check_directory(&peer, &[82, 58, 92, 0xd83d, 0xde80, 0]);

    let mut value = [GUARD; 3];
    assert_eq!(
        first.environment().read_value_into("mOdE", &mut value),
        EnvironmentValueRead::Written(2)
    );
    assert_eq!(value, [0xd83d, 0xde42, 0]);
    assert_eq!(
        peer.environment().read_value_into("mOdE", &mut value),
        EnvironmentValueRead::Written(2)
    );
    assert_eq!(value, [79, 75, 0]);

    check_wide_environment(&first, &peer);
    check_unicode_queries(&first, &peer);
    println!("two command lines and directories copied with exact UTF-16 lengths");
    println!("refused environment names left the buffer intact; valid retry stayed session-local");
}
