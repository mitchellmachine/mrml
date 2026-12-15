//! Hosted model of process exit with a read already admitted.

#![forbid(unsafe_code)]

use std::cell::Cell;
use std::rc::Rc;

use mrml_doors_linux::descriptor::DescriptorNumber;
use mrml_doors_linux::input::{FiniteInput, OpenInputDescription, ReadByteCount};

struct FixtureStorage {
    bytes: [u8; 3],
    returns: Cell<usize>,
}

struct FixtureLoan<'a>(&'a FixtureStorage);

impl FixtureLoan<'_> {
    fn return_to_owner(self) {
        self.0.returns.set(self.0.returns.get() + 1);
    }
}

struct Description<'a> {
    input: OpenInputDescription<'a>,
    loan: FixtureLoan<'a>,
}

struct RunningProcess<'a>([Rc<Description<'a>>; 2]);

impl<'a> RunningProcess<'a> {
    fn begin_read(&self, slot: DescriptorNumber) -> Option<PendingRead<'a>> {
        let slot = usize::try_from(slot.get()).ok()?;
        self.0.get(slot).cloned().map(PendingRead)
    }

    fn begin_exit(self) -> ExitingProcess<'a> {
        let [description, alias] = self.0;
        drop(alias);
        ExitingProcess(description)
    }
}

struct PendingRead<'a>(Rc<Description<'a>>);

impl PendingRead<'_> {
    fn finish(self, output: &mut [u8]) -> ReadByteCount {
        self.0.input.alias().read_into(output)
    }
}

struct ExitingProcess<'a>(Rc<Description<'a>>);

impl ExitingProcess<'_> {
    fn try_finish(self) -> Result<(), Self> {
        let loan = {
            let description = Rc::try_unwrap(self.0).map_err(Self)?;
            description.loan
        };
        loan.return_to_owner();
        Ok(())
    }
}

#[test]
fn process_exit_waits_for_in_flight_read_before_returning_lease() {
    let storage = FixtureStorage {
        bytes: *b"abc",
        returns: Cell::new(0),
    };
    let description = Rc::new(Description {
        input: OpenInputDescription::new(FiniteInput::new(&storage.bytes)),
        loan: FixtureLoan(&storage),
    });
    let process = RunningProcess([Rc::clone(&description), description]);
    assert!(Rc::ptr_eq(&process.0[0], &process.0[1]));
    let second = DescriptorNumber::new(1).unwrap();
    let read = process.begin_read(second).unwrap();

    let exiting = process.begin_exit();
    let Err(exiting) = exiting.try_finish() else {
        panic!("exit returned the loan before the read finished");
    };
    assert_eq!(storage.returns.get(), 0);

    let mut output = [0; 2];
    assert_eq!(read.finish(&mut output).get(), 2);
    assert_eq!(&output, b"ab");
    assert_eq!(storage.returns.get(), 0);

    assert!(exiting.try_finish().is_ok());
    assert_eq!(storage.returns.get(), 1);
    assert_eq!(&storage.bytes, b"abc");
}
