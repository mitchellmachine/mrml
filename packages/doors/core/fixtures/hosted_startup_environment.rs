//! In-memory Windows startup with explicit process arguments and environment.

#![forbid(unsafe_code)]

use mrml_windows_compat::{ConsoleFixture, STD_OUTPUT_HANDLE, hosted_startup::EnvironmentBlock};

fn main() {
    let command_line = "example.exe \"Ada Lovelace\"\0"
        .encode_utf16()
        .collect::<Vec<_>>();
    let environment_units = "EMPTY=\0Greeting=Olá 🌍\0\0"
        .encode_utf16()
        .collect::<Vec<_>>();
    let environment =
        EnvironmentBlock::parse(&environment_units).expect("valid startup environment");

    let mut stdout = [0; 64];
    let mut process = ConsoleFixture::with_command_line(Some(&mut stdout), &command_line)
        .expect("valid startup arguments");
    let recipient = {
        let mut arguments = process.command_line().expect("supplied arguments").args();
        let program =
            String::from_utf16(arguments.next().expect("program name")).expect("UTF-16 name");
        let recipient = String::from_utf16(arguments.next().expect("recipient argument"))
            .expect("UTF-16 recipient");
        assert!(arguments.next().is_none());
        assert_eq!(program, "example.exe");
        recipient
    };

    let greeting = String::from_utf16(environment.value("gREETING").expect("supplied greeting"))
        .expect("UTF-16 greeting");
    assert_eq!(environment.value("EMPTY"), Some(&[][..]));
    assert_eq!(environment.value("MISSING"), None);

    let message = format!("{greeting}, {recipient}!\n");
    let output = process
        .get_std_handle(STD_OUTPUT_HANDLE)
        .expect("granted stdout");
    assert_eq!(
        process.write_file(output, message.as_bytes()),
        Ok(message.len())
    );
    assert_eq!(process.exit_status(), None);
    process
        .exit_process(0x8000_0025)
        .expect("first modeled exit");
    assert_eq!(process.output(), "Olá 🌍, Ada Lovelace!\n".as_bytes());
    assert_eq!(process.exit_status(), Some(0x8000_0025));

    print!("{}", String::from_utf8_lossy(process.output()));
    println!("environment: EMPTY present, MISSING absent");
    println!(
        "modeled exit: {:#010x}",
        process.exit_status().expect("modeled exit")
    );
}
