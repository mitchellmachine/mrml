//! Explicit directory metadata and arguments for an in-memory startup.

#![forbid(unsafe_code)]

use mrml_windows_compat::{
    ConsoleFixture, STD_OUTPUT_HANDLE,
    current_directory::{CurrentDirectory, DirectoryRead},
};

fn main() {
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
