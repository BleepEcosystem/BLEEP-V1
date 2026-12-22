#![no_main]

use bleep_rpc::{MintReq, StakeRequest, TxReq, UnstakeRequest};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The free `parse_*_request` wrappers were removed as dead code in
    // Cleanup PR-4; the `Type::parse` entry points they delegated to are
    // still the RPC request-parsing surface, so fuzz those directly.
    let _ = TxReq::parse(data);
    let _ = MintReq::parse(data);
    let _ = StakeRequest::parse(data);
    let _ = UnstakeRequest::parse(data);
});
