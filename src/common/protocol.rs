//! The sans-IO contract every protocol layer implements.
//!
//! A layer is a plain synchronous state machine: it never touches a socket, a
//! channel or the clock. Input is pushed in with `handle_*`, and everything the
//! layer wants to happen is pulled out with `poll_*`. Time is passed in
//! explicitly (`now`), and a layer reports its next deadline through
//! [`Protocol::poll_timeout`] so the driver knows when to call
//! [`Protocol::handle_timeout`].
//!
//! ```text
//!            layer above
//!     poll_read ▲     │ handle_write
//!               │     ▼
//!          ┌─────────────────┐  poll_event / poll_timeout
//!          │     Protocol    │──────────────────────────▶ driver
//!          └─────────────────┘◀────────────────────────── handle_timeout
//!   handle_read ▲     │ poll_write
//!               │     ▼
//!            layer below
//! ```
//!
//! [`crate::rtc_core::RtcCore`] stacks the layers and moves messages between
//! them; [`crate::rtc_peer_connection`] is the only place that does I/O.

use std::time::Instant;

use anyhow::Result;

pub trait Protocol {
    /// Message coming up from the layer below (or the network).
    type Rin;
    /// Message delivered up to the layer above.
    type Rout;
    /// Message coming down from the layer above.
    type Win;
    /// Message handed down to the layer below (or the network).
    type Wout;
    /// Out-of-band notification for the owner (state changes, keys, ...).
    type Event;

    fn handle_read(&mut self, msg: Self::Rin, now: Instant) -> Result<()>;

    fn poll_read(&mut self) -> Option<Self::Rout> {
        None
    }

    fn handle_write(&mut self, msg: Self::Win, now: Instant) -> Result<()>;

    fn poll_write(&mut self) -> Option<Self::Wout> {
        None
    }

    fn poll_event(&mut self) -> Option<Self::Event> {
        None
    }

    /// Fires every timer whose deadline is at or before `now`.
    fn handle_timeout(&mut self, _now: Instant) -> Result<()> {
        Ok(())
    }

    /// The earliest pending deadline, if any timer is armed.
    fn poll_timeout(&self) -> Option<Instant> {
        None
    }
}
