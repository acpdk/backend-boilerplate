#![no_main]

// The Svix signature headers and body of a mail webhook.
libfuzzer_sys::fuzz_target!(|input: (&str, &str, &str, &[u8])| {
    let (id, timestamp, signatures, body) = input;
    mail::fuzzing::webhook(id, timestamp, signatures, body);
});
