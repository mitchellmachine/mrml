//! Hosted startup with caller-owned arguments, environment, and directory.

#![forbid(unsafe_code)]

use mrml_windows_compat::{
    ConsoleFixture, STD_OUTPUT_HANDLE,
    current_directory::{CurrentDirectory, DirectoryRead, MAX_CURRENT_DIRECTORY_UNITS},
    hosted_startup::EnvironmentBlock,
};

fn run_startup<'a>(
    command_line: &[u16],
    environment: &[u16],
    directory: &[u16],
    output: &'a mut [u8],
) -> ConsoleFixture<'a> {
    let environment = EnvironmentBlock::parse(environment).expect("bounded environment block");
    assert_eq!(environment.value("EMPTY"), Some(&[][..]));
    assert_eq!(environment.value("MISSING"), None);
    let greeting = String::from_utf16(environment.value("gREETING").expect("supplied greeting"))
        .expect("Unicode greeting");

    let directory = CurrentDirectory::parse(directory).expect("supported startup directory");
    let DirectoryRead::Required(capacity) = directory.read_into(&mut []) else {
        panic!("directory capacity includes its terminator");
    };
    let capacity = capacity as usize;
    let mut buffer = [0xffff; MAX_CURRENT_DIRECTORY_UNITS];
    assert_eq!(
        directory.read_into(&mut buffer[..capacity - 1]),
        DirectoryRead::Required(capacity as u32)
    );
    assert!(buffer.iter().all(|&unit| unit == 0xffff));
    let DirectoryRead::Written(units) = directory.read_into(&mut buffer[..capacity]) else {
        panic!("the exact capacity must fit");
    };
    let units = units as usize;
    assert_eq!(units + 1, capacity);
    assert_eq!(buffer[units], 0);
    let path = String::from_utf16(&buffer[..units]).expect("Unicode directory");

    let mut process = ConsoleFixture::with_command_line(Some(output), command_line)
        .expect("bounded startup arguments");
    let recipient = {
        let mut args = process
            .command_line()
            .expect("supplied command line")
            .args();
        assert!(args.next().is_some());
        assert_eq!(args.next(), Some(&[][..]));
        let recipient =
            String::from_utf16(args.next().expect("recipient")).expect("Unicode argument");
        assert!(args.next().is_none());
        recipient
    };

    let text = format!(
        "directory: {path} ({capacity} units including NUL)\n\
         argv[1]: <empty>\n\
         {greeting}, {recipient}!\n"
    );
    let stdout = process
        .get_std_handle(STD_OUTPUT_HANDLE)
        .expect("granted stdout");
    assert_eq!(process.write_file(stdout, text.as_bytes()), Ok(text.len()));
    assert_eq!(process.exit_status(), None);
    process
        .exit_process(0x8000_0025)
        .expect("first modeled exit");
    process
}

fn main() {
    let command_line = "example.exe \"\" \"雪 🌿\"\0"
        .encode_utf16()
        .collect::<Vec<_>>();
    let environment = "EMPTY=\0Greeting=Olá 🌍\0\0"
        .encode_utf16()
        .collect::<Vec<_>>();
    let directory = "Q:\\Atelier\\Café\0".encode_utf16().collect::<Vec<_>>();
    let mut output = [0; 128];

    let process = run_startup(&command_line, &environment, &directory, &mut output);
    assert_eq!(
        process.output(),
        "directory: Q:\\Atelier\\Café (16 units including NUL)\nargv[1]: <empty>\nOlá 🌍, 雪 🌿!\n"
            .as_bytes()
    );
    assert_eq!(process.exit_status(), Some(0x8000_0025));
    print!("{}", String::from_utf8_lossy(process.output()));
    println!(
        "modeled exit: {:#010x}",
        process.exit_status().expect("modeled exit")
    );
}
