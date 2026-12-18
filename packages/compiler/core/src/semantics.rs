mod local_call_arity;

include!("semantics/implementation.rs");
include!("semantics/tests.rs");

pub(crate) use local_call_arity::check_direct_local_calls;
