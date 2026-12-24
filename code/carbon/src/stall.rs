//! A stall that sells one thing at one price, and asks the bank each time.

use std::net::SocketAddr;

use crate::error::Error;
use crate::wire::{self, Phone};

/// Open a stall's counter. The phone leads to the bank.
pub fn open(price: u64, bank: Phone) -> Result<SocketAddr, Error> {
    wire::serve(move |line| match line.split_once(' ') {
        None if line == "price" => Ok(price.to_string()),
        Some(("pay", coins)) => {
            let stall = &bank.from;
            bank.ask(&format!("deposit {stall} {price} {coins}"))
        }
        _ => Err(Error::NotUnderstood),
    })
}
