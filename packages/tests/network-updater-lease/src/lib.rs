#![forbid(unsafe_code)]

//! Socket-free model of Network's updater lease custody through in-memory IPC.

#[cfg(test)]
mod guest_dispatch;
#[cfg(test)]
mod guest_update;

#[cfg(test)]
mod packet;
