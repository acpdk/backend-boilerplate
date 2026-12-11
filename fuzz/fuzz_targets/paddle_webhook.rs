#![no_main]

// The Paddle-Signature header and body of a billing webhook.
libfuzzer_sys::fuzz_target!(|input: (&str, &[u8])| billing::fuzzing::webhook(input.0, input.1));
